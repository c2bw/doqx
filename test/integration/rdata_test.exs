defmodule Doqx.RdataIntegrationTest do
  use ExUnit.Case, async: true

  alias Doqx.{Message, Question, Record, Wire}
  alias Doqx.DNS.Codec
  alias Doqx.TestPeer, as: Peer

  defmodule Handler do
    @behaviour Doqx.Handler

    @impl true
    def handle_query(%{additional: [_ | _] = records} = query, _context, _records),
      do: {:ok, Message.reply(query, answers: records)}

    def handle_query(query, _context, records),
      do: {:ok, Message.reply(query, answers: records)}
  end

  @name <<4, "host", 4, "test", 0>>
  # Compressed with pointers to the question name at 12 and to "test." at 17.
  @records [
    {17, <<0xC00C::16, 3, "txt", 0xC011::16>>, <<@name::binary, 3, "txt", 4, "test", 0>>},
    {18, <<1::16, 0xC00C::16>>, <<1::16, @name::binary>>}
  ]

  setup_all do
    Doqx.TestCertificates.create()
  end

  test "D05 a client receives RP and AFSDB from a server that compresses them", ctx do
    peer =
      start_supervised!(
        Peer.child(ctx, fn conn ->
          for _ <- @records do
            {:ok, stream} = Quicx.accept_stream(conn)
            {%{questions: [%{type: type}]}, _} = Peer.read!(stream)
            {^type, compressed, _} = List.keyfind(@records, type, 0)
            :ok = Quicx.send(stream, frame(0x8180, type, compressed), fin: true)
          end

          Quicx.wait_closed(conn, 5_000)
        end)
      )

    {:ok, {_, port}} = Quicx.Listener.sockname(peer)
    client = connect(ctx, port)

    for {type, _, expanded} <- @records do
      assert {:ok, %{answers: [%{type: ^type, data: ^expanded}]}} =
               Doqx.resolve(client, "host.test", type)
    end
  end

  test "D05 a listener reads and answers RP and AFSDB", ctx do
    records =
      for {type, _, data} <- @records, do: %Record{name: "host.test.", type: type, data: data}

    listener =
      start_supervised!(
        {Doqx.Listener,
         port: 0, certfile: ctx.cert, keyfile: ctx.key, handler: {Handler, records}}
      )

    {:ok, {_, port}} = Doqx.Listener.sockname(listener)

    # The handler's own records reach a client, and a client can send them too.
    client = connect(ctx, port)
    assert {:ok, %{rcode: :noerror, answers: ^records}} = Doqx.resolve(client, "host.test", 17)
    query = %Message{questions: [%Question{name: "host.test.", type: 18}], additional: records}
    assert {:ok, %{rcode: :noerror, answers: ^records}} = Doqx.query(client, query)

    # Compressed in a query, they reach the handler expanded.
    {:ok, conn} = Quicx.connect({127, 0, 0, 1}, port, alpn: ["doq"], cacertfile: ctx.ca)

    for {type, compressed, expanded} <- @records do
      {:ok, stream} = Quicx.open_stream(conn, :bidi)
      :ok = Quicx.send(stream, frame(0x0100, type, compressed), fin: true)

      assert {%{rcode: :noerror, answers: [%{type: ^type, data: ^expanded}]}, bytes} =
               Peer.read!(stream)

      assert String.contains?(bytes, expanded)
    end
  end

  # One question, and one record that is an answer in a response and additional in a query.
  defp frame(flags, type, rdata) do
    counts = if flags >= 0x8000, do: <<1::16, 0::32>>, else: <<0::32, 1::16>>

    packet =
      <<0::16, flags::16, 1::16, counts::binary, @name::binary, type::16, 1::16, 0xC00C::16,
        type::16, 1::16, 0::32, byte_size(rdata)::16, rdata::binary>>

    assert {:ok, _} = Codec.decode(packet)
    {:ok, frame} = Wire.encode(packet)
    frame
  end

  defp connect(ctx, port) do
    assert {:ok, client} =
             Doqx.connect("localhost", bootstrap_ip: {127, 0, 0, 1}, port: port, ca_file: ctx.ca)

    client
  end
end
