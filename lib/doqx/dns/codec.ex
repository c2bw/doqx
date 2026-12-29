defmodule Doqx.DNS.Codec do
  @moduledoc false

  alias Doqx.{Message, Question, Record}
  alias Doqx.DNS.{Codes, Name, Rdata}

  @max_size 65_535
  @max_entries 1024
  @max_options 256

  def decode(packet) when is_binary(packet) and byte_size(packet) in 12..65_535 do
    case packet do
      <<id::16, qr::1, opcode::4, aa::1, tc::1, rd::1, ra::1, _z::1, ad::1, cd::1, rcode::4,
        qd::16, an::16, ns::16, ar::16, _::binary>> ->
        ensure(qd + an + ns + ar <= @max_entries, :section_limit)

        # Expanded RDATA must still fit in a message.
        room = @max_size - byte_size(packet)
        state = {packet, 12, MapSet.new(), nil, room}
        {questions, state} = read_entries(qd, state, &question/1, [])
        {answers, state} = read_entries(an, state, &record(&1, false), [])
        {authority, state} = read_entries(ns, state, &record(&1, false), [])
        {additional, {_, pos, _, opt, _}} = read_entries(ar, state, &record(&1, true), [])
        ensure(pos == byte_size(packet), :trailing_dns_bytes)
        {edns, extended_rcode} = opt || {nil, 0}

        {:ok,
         %Message{
           id: id,
           qr: qr == 1,
           opcode: Codes.decode_opcode(opcode),
           aa: aa == 1,
           tc: tc == 1,
           rd: rd == 1,
           ra: ra == 1,
           ad: ad == 1,
           cd: cd == 1,
           rcode: Codes.decode_rcode(extended_rcode * 16 + rcode),
           questions: questions,
           answers: answers,
           authority: authority,
           additional: additional,
           edns: edns
         }}

      _ ->
        {:error, :invalid_header}
    end
  catch
    {:dns, reason} -> {:error, reason}
  end

  def decode(_), do: {:error, :message_size}

  def encode(%Message{} = message, limit \\ 65_535) do
    %{questions: questions, answers: answers, authority: authority, additional: additional} =
      message

    remaining = limit - 12
    {qd, q, remaining} = write_entries(questions, &encode_question/1, remaining, @max_entries)
    {an, a, remaining} = write_entries(answers, &encode_record/1, remaining, @max_entries - qd)

    {ns, n, remaining} =
      write_entries(authority, &encode_record/1, remaining, @max_entries - qd - an)

    {ar, r, remaining} =
      write_entries(additional, &encode_record/1, remaining, @max_entries - qd - an - ns)

    rcode = uint(Codes.rcode(message.rcode), 4095)
    id = uint(message.id, 65_535)
    opcode = uint(Codes.opcode(message.opcode), 15)
    {ar, opt} = encode_opt(message.edns, rcode, ar)
    ensure(qd + an + ns + ar <= @max_entries, :section_limit)
    ensure(IO.iodata_length(opt) <= remaining, :message_size)

    header =
      <<id::16, flag(message.qr)::1, opcode::4, flag(message.aa)::1, flag(message.tc)::1,
        flag(message.rd)::1, flag(message.ra)::1, 0::1, flag(message.ad)::1, flag(message.cd)::1,
        rem(rcode, 16)::4, qd::16, an::16, ns::16, ar::16>>

    {:ok, IO.iodata_to_binary([header, q, a, n, r, opt])}
  catch
    {:dns, reason} -> {:error, reason}
  end

  defp read_entries(0, state, _read, acc), do: {Enum.reverse(acc), state}

  defp read_entries(n, state, read, acc) do
    {value, state} = read.(state)
    read_entries(n - 1, state, read, if(value == :opt, do: acc, else: [value | acc]))
  end

  defp question({packet, pos, known, opt, room}) do
    {name, pos, known} = Name.decode(packet, pos, byte_size(packet), known)

    case tail(packet, pos) do
      <<type::16, class::16, _::binary>> when type != 0 and class != 0 ->
        {%Question{name: name, type: Codes.decode_type(type), class: Codes.decode_class(class)},
         {packet, pos + 4, known, opt, room}}

      _ ->
        fail(:invalid_question)
    end
  end

  defp record({packet, start, known, opt, room}, additional?) do
    {name, pos, known} = Name.decode(packet, start, byte_size(packet), known)

    case tail(packet, pos) do
      <<type::16, class::16, ttl::32, size::16, _data::binary-size(size), _::binary>> ->
        start_data = pos + 10
        end_data = start_data + size

        if type == 41 do
          ensure(additional? and opt == nil and :binary.at(packet, start) == 0, :invalid_opt)
          opt = decode_opt(class, ttl, binary_part(packet, start_data, size))
          {:opt, {packet, end_data, known, opt, room}}
        else
          ensure(type != 0 and class != 0, :invalid_record)
          {data, known} = Rdata.decode(type, class, packet, start_data, end_data, known)
          room = if Rdata.expands?(type), do: room - byte_size(data) + size, else: room
          ensure(room >= 0, :message_size)

          {%Record{
             name: name,
             type: Codes.decode_type(type),
             class: Codes.decode_class(class),
             ttl: ttl,
             data: data
           }, {packet, end_data, known, opt, room}}
        end

      _ ->
        fail(:invalid_record)
    end
  end

  defp decode_opt(udp_size, ttl, data) do
    <<extended_rcode, version, do_bit::1, _reserved::15>> = <<ttl::32>>
    options = decode_options(data, @max_options, [])
    {%{udp_size: udp_size, version: version, do: do_bit == 1, options: options}, extended_rcode}
  end

  defp decode_options(<<>>, _, acc), do: Enum.reverse(acc)
  defp decode_options(<<11::16, _::binary>>, _, _), do: fail(:edns_keepalive)

  defp decode_options(<<code::16, size::16, data::binary-size(size), rest::binary>>, left, acc)
       when left > 0 do
    decode_options(rest, left - 1, [{code, data} | acc])
  end

  defp decode_options(_, _, _), do: fail(:invalid_edns_options)

  defp write_entries(entries, fun, remaining, max),
    do: write_entries(entries, fun, remaining, max, 0, [])

  defp write_entries([], _, remaining, _, count, acc), do: {count, Enum.reverse(acc), remaining}

  defp write_entries([entry | rest], fun, remaining, max, count, acc) when count < max do
    bytes = fun.(entry)
    remaining = remaining - IO.iodata_length(bytes)
    ensure(remaining >= 0, :message_size)
    write_entries(rest, fun, remaining, max, count + 1, [bytes | acc])
  end

  defp write_entries(_, _, _, _, _, _), do: fail(:section_limit)

  defp encode_question(%Question{name: name, type: type, class: class}) do
    [Name.encode(name), <<positive(Codes.type(type))::16, positive(Codes.class(class))::16>>]
  end

  defp encode_question(_), do: fail(:invalid_question)

  defp encode_record(%Record{name: name, type: type, class: class, ttl: ttl, data: data}) do
    type = positive(Codes.type(type))
    class = positive(Codes.class(class))
    ensure(type != 41, :invalid_opt)
    data = Rdata.encode(type, class, data)
    size = uint(IO.iodata_length(data), 65_535)
    [Name.encode(name), <<type::16, class::16, uint(ttl, 4_294_967_295)::32, size::16>>, data]
  end

  defp encode_record(_), do: fail(:invalid_record)

  defp encode_opt(nil, rcode, ar) when rcode < 16, do: {ar, []}
  defp encode_opt(nil, _, _), do: fail(:missing_edns)

  defp encode_opt(
         %{udp_size: udp_size, version: version, do: do_bit, options: options},
         rcode,
         ar
       ) do
    {_, options, remaining} = write_entries(options, &encode_option/1, 65_535, @max_options)
    size = 65_535 - remaining

    {ar + 1,
     [
       <<0, 41::16, uint(udp_size, 65_535)::16, div(rcode, 16), uint(version, 255),
         flag(do_bit)::1, 0::15, size::16>>,
       options
     ]}
  end

  defp encode_opt(_, _, _), do: fail(:invalid_opt)
  defp encode_option({11, _}), do: fail(:edns_keepalive)

  defp encode_option({code, data}) when is_binary(data) and byte_size(data) <= 65_535,
    do: [<<uint(code, 65_535)::16, byte_size(data)::16>>, data]

  defp encode_option(_), do: fail(:invalid_edns_options)

  defp tail(packet, pos), do: binary_part(packet, pos, byte_size(packet) - pos)
  defp positive(n) when is_integer(n) and n > 0 and n <= 65_535, do: n
  defp positive(_), do: fail(:invalid_number)
  defp uint(n, max) when is_integer(n) and n >= 0 and n <= max, do: n
  defp uint(_, _), do: fail(:invalid_number)
  defp flag(true), do: 1
  defp flag(false), do: 0
  defp flag(_), do: fail(:invalid_flag)
  defp ensure(true, _), do: :ok
  defp ensure(false, reason), do: fail(reason)
  defp fail(reason), do: throw({:dns, reason})
end
