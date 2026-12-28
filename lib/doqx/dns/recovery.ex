defmodule Doqx.DNS.Recovery do
  @moduledoc false

  alias Doqx.Message
  alias Doqx.DNS.{Codes, Padding}

  # Called only after regular decoding fails. Walk the envelope without using
  # names or RDATA. A complete walk can rule out a signature before replying.
  def scan(
        <<0::16, qr::1, opcode::4, _aa_tc::2, rd::1, _ra_z_ad::3, cd::1, _rcode::4, qd::16,
          an::16, ns::16, ar::16, rest::binary>>
      )
      when qd + an + ns + ar <= 1024 do
    rest = questions(rest, qd)
    {rest, state} = records(rest, an + ns, false, %{opt: nil, signed: false})
    {rest, state} = records(rest, ar, true, state)

    cond do
      state.signed ->
        {:error, :signed_message}

      qr == 1 ->
        {:error, :unexpected_response}

      rest != <<>> ->
        {:error, :unrecoverable_syntax}

      true ->
        {:ok,
         %Message{opcode: Codes.decode_opcode(opcode), rd: rd == 1, cd: cd == 1, edns: state.opt}}
    end
  catch
    {:recover, reason} -> {:error, reason}
  end

  def scan(_), do: {:error, :unrecoverable_syntax}

  defp questions(rest, 0), do: rest

  defp questions(bytes, count) do
    case skip_name(bytes, 255) do
      <<_::32, rest::binary>> -> questions(rest, count - 1)
      _ -> fail(:unrecoverable_syntax)
    end
  end

  defp records(rest, 0, _, state), do: {rest, state}

  defp records(bytes, count, additional?, state) do
    case skip_name(bytes, 255) do
      <<type::16, _::16, _ext_rcode, _version, do_bit::1, _z::15, size::16,
        rdata::binary-size(size), rest::binary>> ->
        state =
          case {type, bytes, additional?} do
            {41, _, true} ->
              # Even an otherwise malformed OPT can identify a forbidden option.
              options(rdata)

              if match?(<<0, _::binary>>, bytes),
                do: %{state | opt: state.opt || %{Padding.edns() | do: do_bit == 1}},
                else: state

            {type, _, _} when type in [24, 250] ->
              %{state | signed: true}

            _ ->
              state
          end

        records(rest, count - 1, additional?, state)

      _ ->
        fail(:unrecoverable_syntax)
    end
  end

  defp skip_name(<<0, rest::binary>>, _), do: rest
  defp skip_name(<<3::2, _offset::14, rest::binary>>, _), do: rest

  defp skip_name(<<size, _::binary-size(size), rest::binary>>, budget)
       when size in 1..63 and size < budget,
       do: skip_name(rest, budget - size - 1)

  defp skip_name(_, _), do: fail(:unrecoverable_syntax)

  defp options(<<11::16, _::binary>>), do: fail(:edns_keepalive)
  defp options(<<_::16, size::16, _::binary-size(size), rest::binary>>), do: options(rest)
  defp options(_), do: :ok

  defp fail(reason), do: throw({:recover, reason})
end
