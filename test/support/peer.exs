defmodule Doqx.TestPeer do
  @behaviour Quicx.Listener
  alias Doqx.{Message, Record, Wire}
  alias Doqx.DNS.Codec

  def child(ctx, fun, extra \\ []) do
    {Quicx.Listener,
     port: 0,
     handler: __MODULE__,
     handler_arg: fun,
     transport:
       Keyword.merge(
         [ip: {127, 0, 0, 1}, alpn: ["doq"], certfile: ctx.cert, keyfile: ctx.key],
         extra
       )}
  end

  @impl true
  def handle_connection(conn, fun), do: fun.(conn)

  def read!(stream) do
    wire = read_wire(stream, Wire.new(65_535))
    {:ok, message} = Codec.decode(wire)
    {message, wire}
  end

  defp read_wire(stream, state) do
    case Quicx.recv(stream, 0, 2_000) do
      {:ok, data} ->
        {:ok, state} = Wire.feed(state, data)
        read_wire(stream, state)

      :eof ->
        {:ok, bytes, _} = Wire.eof(state)
        bytes
    end
  end

  def answer(query, ip) do
    [question] = query.questions
    message = Message.reply(query, answers: [%Record{name: question.name, type: :a, data: ip}])
    frame(message)
  end

  def keepalive_frame(message) do
    {:ok, <<head::binary-size(10), 0::16, sections::binary>>} =
      Codec.encode(%{message | edns: nil})

    opt = <<0, 41::16, 1232::16, 0::32, 4::16, 11::16, 0::16>>
    {:ok, frame} = Wire.encode(head <> <<1::16>> <> sections <> opt)
    frame
  end

  def frame(message) do
    {:ok, bytes} = Codec.encode(message)
    {:ok, frame} = Wire.encode(bytes)
    frame
  end
end
