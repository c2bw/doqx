defmodule Doqx.DNS.Rdata do
  @moduledoc false
  alias Doqx.DNS.Name

  @names [2, 5, 12, 39]
  # Historic formats with potentially relocatable names, meta-types and reserved values.
  @unsupported [
    3,
    4,
    7,
    8,
    9,
    14,
    17,
    18,
    21,
    23,
    26,
    30,
    38,
    249,
    251,
    252,
    253,
    254,
    255,
    65_535
  ]
  @signed [24, 250]
  @structured @names ++ [1, 6, 15, 16, 28, 33]

  def decode(type, class, packet, start, stop, known) do
    data = binary_part(packet, start, stop - start)

    case {type, class, data} do
      {1, 1, <<a, b, c, d>>} ->
        {{a, b, c, d}, known}

      {28, 1, <<a::16, b::16, c::16, d::16, e::16, f::16, g::16, h::16>>} ->
        {{a, b, c, d, e, f, g, h}, known}

      {16, _, <<_, _::binary>>} ->
        {txt(data, []), known}

      {type, _, _} when type in @names ->
        read_name(packet, start, stop, known, type != 39)

      {15, _, <<preference::16, _::binary>>} ->
        {target, known} = read_name(packet, start + 2, stop, known, true)
        {{preference, target}, known}

      {33, _, <<priority::16, weight::16, port::16, _::binary>>} ->
        {target, known} = read_name(packet, start + 6, stop, known, false)
        {{priority, weight, port, target}, known}

      {6, _, _} ->
        {mname, next, known} = Name.decode(packet, start, stop, known)
        {rname, next, known} = Name.decode(packet, next, stop, known)

        case binary_part(packet, next, stop - next) do
          <<serial::32, refresh::32, retry::32, expire::32, minimum::32>> ->
            {{mname, rname, serial, refresh, retry, expire, minimum}, known}

          _ ->
            fail(:invalid_rdata)
        end

      _ ->
        opaque(type, data)
        {data, known}
    end
  end

  def encode(1, 1, {a, b, c, d}),
    do: <<uint(a, 255), uint(b, 255), uint(c, 255), uint(d, 255)>>

  def encode(28, 1, {a, b, c, d, e, f, g, h}) do
    for part <- [a, b, c, d, e, f, g, h], into: <<>>, do: <<uint(part, 65_535)::16>>
  end

  def encode(type, _, name) when type in @names, do: Name.encode(name)

  def encode(15, _, {preference, target}),
    do: [<<uint(preference, 65_535)::16>>, Name.encode(target)]

  def encode(33, _, {priority, weight, port, target}) do
    [
      <<uint(priority, 65_535)::16, uint(weight, 65_535)::16, uint(port, 65_535)::16>>,
      Name.encode(target)
    ]
  end

  def encode(6, _, {mname, rname, serial, refresh, retry, expire, minimum}) do
    numbers =
      for n <- [serial, refresh, retry, expire, minimum],
          into: <<>>,
          do: <<uint(n, 4_294_967_295)::32>>

    [Name.encode(mname), Name.encode(rname), numbers]
  end

  def encode(16, _, [_ | _] = data), do: write_txt(data, 65_535, [])
  def encode(type, _, data), do: opaque(type, data)

  defp read_name(packet, start, stop, known, compression?) do
    basis = if compression?, do: known, else: MapSet.new()
    {name, next, offsets} = Name.decode(packet, start, stop, basis)
    if stop != next, do: fail(:invalid_rdata)
    {name, if(compression?, do: offsets, else: MapSet.union(known, offsets))}
  end

  defp txt(<<>>, acc), do: Enum.reverse(acc)
  defp txt(<<size, item::binary-size(size), rest::binary>>, acc), do: txt(rest, [item | acc])
  defp txt(_, _), do: fail(:invalid_rdata)

  defp write_txt([], _, acc), do: Enum.reverse(acc)

  defp write_txt([item | rest], left, acc)
       when is_binary(item) and byte_size(item) <= 255 and byte_size(item) < left do
    write_txt(rest, left - byte_size(item) - 1, [[<<byte_size(item)>>, item] | acc])
  end

  defp write_txt(_, _, _), do: fail(:invalid_rdata)

  defp opaque(type, _) when type in @signed, do: fail(:signed_message)
  defp opaque(type, _) when type in @unsupported, do: fail(:unsupported_rdata)
  defp opaque(type, _) when type in @structured, do: fail(:invalid_rdata)
  defp opaque(_, data) when is_binary(data) and byte_size(data) <= 65_535, do: data
  defp opaque(_, _), do: fail(:invalid_rdata)

  defp uint(n, max) when is_integer(n) and n >= 0 and n <= max, do: n
  defp uint(_, _), do: fail(:invalid_rdata)
  defp fail(reason), do: throw({:dns, reason})
end
