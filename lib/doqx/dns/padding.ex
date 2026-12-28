defmodule Doqx.DNS.Padding do
  @moduledoc false

  alias Doqx.DNS.Codec

  def edns, do: %{udp_size: 1232, version: 0, do: false, options: []}

  def query(message, limit), do: pad(message, message.edns || edns(), 128, limit)

  # A request without EDNS gets a response without it, and so without padding
  # (RFC 6891 §7, RFC 7830 §4). Handlers may return a forwarded message with EDNS.
  def response(message, %{edns: nil}, limit), do: Codec.encode(%{message | edns: nil}, limit)

  def response(message, request, limit) do
    opt = message.edns || %{edns() | do: request.edns.do}
    pad(message, opt, 468, limit)
  end

  defp pad(message, %{version: 0, options: options} = opt, block, limit) do
    with {:ok, options} <- remove_padding(options, 256, []),
         {:ok, base} <-
           Codec.encode(%{message | edns: %{opt | options: [{12, <<>>} | options]}}, limit) do
      size = byte_size(base)
      rounded = size + rem(block - rem(size, block), block)
      target = min(rounded, 65_535)
      padding = :binary.copy(<<0>>, target - size)
      message = %{message | edns: %{opt | options: options ++ [{12, padding}]}}

      case Codec.encode(message, limit) do
        {:ok, bytes} when byte_size(bytes) == target -> {:ok, bytes}
        {:error, _} = error -> error
        _ -> {:error, :padding_size}
      end
    end
  end

  defp pad(_, _, _, _), do: {:error, :edns_version}

  defp remove_padding([], _, acc), do: {:ok, Enum.reverse(acc)}
  defp remove_padding([{11, _} | _], _, _), do: {:error, :edns_keepalive}

  defp remove_padding([{12, data} | rest], left, acc)
       when left > 0 and is_binary(data) and byte_size(data) <= 65_535,
       do: remove_padding(rest, left - 1, acc)

  defp remove_padding([option | rest], left, acc) when left > 0,
    do: remove_padding(rest, left - 1, [option | acc])

  defp remove_padding(_, _, _), do: {:error, :invalid_edns_options}
end
