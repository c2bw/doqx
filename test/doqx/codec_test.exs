defmodule Doqx.CodecTest do
  use ExUnit.Case, async: true
  doctest Doqx.DNS.Codec

  alias Doqx.{DNS, Message, Question, Record}
  alias Doqx.DNS.{Codec, Padding}

  test "D06 a message keeps its ID and TCP keepalive option" do
    # RFC 7828 §3.1: no TIMEOUT in queries, two bytes in responses.
    for data <- [<<>>, <<0, 100>>] do
      message = %{query() | id: 4242, edns: edns([{10, "cookie00"}, {11, data}])}
      assert {:ok, bytes} = Codec.encode(message)
      assert {:ok, ^message} = Codec.decode(bytes)
      assert :ok = Codec.check_query(message)
    end
  end

  test "D06 TCP keepalive remains an error over DoQ" do
    message = %{query() | edns: edns([{11, <<>>}])}
    assert {:ok, bytes} = Codec.encode(message)
    assert {:error, :edns_keepalive} = DNS.decode(bytes)
    assert {:error, :edns_keepalive} = DNS.decode_request(bytes)
    assert {:error, :edns_keepalive} = DNS.encode_query(message, 65_535)

    padded = %{query() | edns: Padding.edns()}
    reply = Message.reply(padded, edns: edns([{11, <<>>}]))
    assert {:error, :edns_keepalive} = DNS.encode_response(reply, padded, 65_535)

    # Also when the option is cut short, or something else is wrong as well.
    size = byte_size(bytes) - 6
    <<head::binary-size(^size), _::48>> = bytes

    for options <- [<<11::16, 9::16>>, <<10::16, 0::16, 11::16>>] do
      malformed = <<head::binary, byte_size(options)::16, options::binary>>
      assert {:error, :invalid_edns_options} = Codec.decode(malformed)
      assert {:error, :edns_keepalive} = DNS.decode(malformed)
      assert {:error, :edns_keepalive} = DNS.decode_request(malformed)
    end
  end

  test "D06 the encoded size is limited" do
    assert {:ok, bytes} = Codec.encode(query())
    size = byte_size(bytes)
    assert {:ok, ^bytes} = Codec.encode(query(), size)
    assert {:error, :message_size} = Codec.encode(query(), size - 1)
    assert {:error, :message_size} = Codec.encode(query(), 0)
  end

  test "D06 query checks do not depend on the transport" do
    assert :ok = Codec.check_query(%{query() | id: 7})
    assert {:error, :nonzero_id} = DNS.query_profile(%{query() | id: 7})
    question = hd(query().questions)

    for {message, reason} <- [
          {%{query() | qr: true}, :unexpected_response},
          {%{query() | opcode: 5}, :unsupported_opcode},
          {%{query() | questions: [%{question | type: :axfr}]}, :transfer},
          {%{query() | questions: [%{question | type: 251}]}, :transfer},
          {%{query() | edns: %{Padding.edns() | version: 1}}, :edns_version},
          {%{query() | questions: [%{question | type: :opt}]}, :invalid_question},
          {%{query() | questions: [%{question | class: 254}]}, :invalid_question},
          {%{query() | questions: []}, :invalid_query},
          {%{query() | questions: [question, question]}, :invalid_query},
          {%{query() | tc: true}, :invalid_query}
        ] do
      assert {:error, ^reason} = Codec.check_query(message)
      assert {:error, ^reason} = DNS.query_profile(message)
    end
  end

  test "D06 invalid field values are errors, not exceptions" do
    record = %Record{name: "a.test.", type: :a, data: {192, 0, 2, 1}}

    for message <- [
          %{query() | id: -1},
          %{query() | id: nil},
          %{query() | rcode: :nope},
          %{query() | aa: nil},
          %{query() | answers: nil},
          %{query() | answers: [record | :improper]},
          %{query() | answers: [:not_a_record]},
          %{query() | answers: [%{record | data: {1, 2, 3, 256}}]},
          %{query() | answers: [%{record | data: nil}]},
          %{query() | answers: [%{record | name: nil}]},
          %{query() | answers: [%{record | ttl: -1}]},
          %{query() | answers: [%{record | type: :txt, data: ["a" | "b"]}]},
          %{query() | answers: [%{record | type: :nope}]},
          %{query() | edns: %{}},
          %{query() | edns: edns(nil)},
          %{query() | edns: edns([{12, :nope}])}
        ] do
      assert {:error, reason} = Codec.encode(message)
      assert is_atom(reason)
    end

    for input <- [nil, <<>>, <<1::4>>, :binary.copy(<<0>>, 65_536)],
        do: assert({:error, _} = Codec.decode(input))
  end

  defp query, do: %Message{rd: true, questions: [%Question{name: "a.test.", type: :a}]}
  defp edns(options), do: %{Padding.edns() | options: options}
end
