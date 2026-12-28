defmodule Doqx.DNSTest do
  use ExUnit.Case, async: true
  doctest Doqx.Message

  alias Doqx.{DNS, Message, Question, Record}
  alias Doqx.DNS.{Codec, Padding}

  # Independently constructed RFC 1035 response with an owner pointer to the question.
  @compressed Base.decode16!(
                "000081800001000100000000074578616D706C6504746573740000010001C00C000100010000003C0004C0000201"
              )

  test "D01 absolute/root names, case, length boundaries and compressed owner" do
    assert {:ok,
            %Message{questions: [%{name: "Example.test."}], answers: [%{data: {192, 0, 2, 1}}]} =
              response} =
             Codec.decode(@compressed)

    assert :ok = DNS.response_profile(response, query("example.test"))
    assert {:ok, plain} = Codec.encode(response)
    assert {:ok, ^response} = Codec.decode(plain)

    label = String.duplicate("x", 63)
    max = Enum.join([label, label, label, String.duplicate("z", 61)], ".") <> "."

    for name <- [".", "a.", "a", label, max] do
      assert {:ok, bytes} = Codec.encode(query(name))
      assert {:ok, %{questions: [%{name: normalized}]}} = Codec.decode(bytes)
      assert normalized == if(String.ends_with?(name, "."), do: name, else: name <> ".")
    end

    for name <- [
          label <> "x",
          "q." <> max,
          String.replace_suffix(max, ".", "x."),
          "bad..test",
          "è.test",
          <<0>>,
          "back\\slash"
        ] do
      assert {:error, :invalid_name} = Codec.encode(query(name))
    end

    for pointer <- [0xC01E, 0xC0FF, 0xC00D, 0xC000] do
      <<head::binary-size(30), _::16, tail::binary>> = @compressed
      assert {:error, :invalid_name} = Codec.decode(head <> <<pointer::16>> <> tail)
    end

    assert {:error, :trailing_dns_bytes} = Codec.decode(@compressed <> <<0>>)
    assert {:error, _} = Codec.decode(binary_part(@compressed, 0, byte_size(@compressed) - 1))
    assert {:error, :section_limit} = Codec.decode(<<0::32, 65_535::16, 0::48>>)
  end

  test "D02 common record data and opaque RDATA survive, including large and negative answers" do
    record = fn type, data -> %Record{name: "Example.test.", type: type, data: data, ttl: 30} end
    soa = record.(:soa, {"ns.example.test.", "hostmaster.example.test.", 1, 2, 3, 4, 5})
    txt = List.duplicate(:binary.copy(<<255>>, 255), 7)

    answers = [
      record.(:a, {192, 0, 2, 1}),
      record.(:aaaa, {0x2001, 0xDB8, 0, 0, 0, 0, 0, 1}),
      record.(:cname, "target.example.test."),
      record.(:mx, {5, "mail.example.test."}),
      record.(:txt, txt),
      record.(64_090, <<192, 12, 255>>)
    ]

    req = query()

    for resp <- [
          Message.reply(req, answers: answers, authority: [soa]),
          Message.reply(req, rcode: :nxdomain, authority: [soa]),
          Message.reply(req, authority: [soa]),
          Message.reply(req, rcode: 367, edns: %{Padding.edns() | do: true})
        ] do
      assert {:ok, bytes} = Codec.encode(resp)
      if resp.answers != [], do: assert(byte_size(bytes) > 1232)
      assert {:ok, ^resp} = Codec.decode(bytes)
    end
  end

  test "D03 padding adds one OPT, preserves options and uses final maximum bucket" do
    req = query()

    for {size, target} <- [{82, 128}, {83, 128}, {84, 256}] do
      # DNS query is 30 bytes, OPT 11, option headers 8.
      opt = %{Padding.edns() | options: [{65000, :binary.copy(<<42>>, size - 4)}, {12, <<3>>}]}
      assert {:ok, bytes} = DNS.encode_query(%{req | edns: opt}, 65_535)
      assert byte_size(bytes) == target
      assert <<0::16, _::16, 1::16, 0::16, 0::16, 1::16, _::binary>> = bytes
      assert {:ok, %{edns: %{options: [{65000, _}, {12, padding}]}}} = Codec.decode(bytes)
      assert padding == :binary.copy(<<0>>, byte_size(padding))
    end

    assert {:ok, bytes} = DNS.encode_query(req, 65_535)
    assert byte_size(bytes) == 128
    assert {:ok, padded_req} = Codec.decode(bytes)
    assert {:ok, response} = DNS.encode_response(Message.reply(req), padded_req, 65_535)
    assert byte_size(response) == 468

    raw = %Record{name: ".", type: 65000, data: :binary.copy(<<0>>, 65_470)}
    response = Message.reply(req, answers: [raw])
    assert {:ok, bytes} = DNS.encode_response(response, padded_req, 65_535)
    assert byte_size(bytes) == 65_535
    assert {:ok, %{answers: [^raw]}} = Codec.decode(bytes)
    assert {:error, :message_size} = DNS.encode_response(response, padded_req, 65_534)

    assert {:ok, unpadded} = DNS.encode_response(Message.reply(req), req, 65_535)
    assert {:ok, %{edns: nil}} = Codec.decode(unpadded)

    assert {:ok, padded} =
             DNS.encode_response(Message.reply(req), %{req | edns: Padding.edns()}, 65_535)

    assert byte_size(padded) == 468

    {:ok, <<head::binary-size(10), 0::16, question::binary>>} = Codec.encode(req)
    opt = <<0, 41::16, 1232::16, 0::32, 4::16, 12::16, 0::16>>
    assert {:error, :invalid_opt} = Codec.decode(head <> <<2::16>> <> question <> opt <> opt)
    malformed = <<0, 41::16, 1232::16, 0::32, 4::16, 12::16, 1::16>>

    assert {:error, :invalid_edns_options} =
             Codec.decode(head <> <<1::16>> <> question <> malformed)

    keepalive = <<0, 41::16, 1232::16, 0::32, 4::16, 11::16, 0::16>>
    assert {:error, :edns_keepalive} = DNS.decode(head <> <<1::16>> <> question <> keepalive)

    assert {:error, :edns_keepalive} =
             DNS.encode_query(%{req | edns: %{Padding.edns() | options: [{11, <<>>}]}}, 65_535)
  end

  test "D04 unsupported and invalid queries are rejected before serialization" do
    for {request, reason} <- [
          {%{query() | id: 7}, :nonzero_id},
          {%{query() | opcode: 5}, :unsupported_opcode},
          {%{query() | questions: [%Question{name: ".", type: 252}]}, :transfer},
          {%{query() | questions: [%Question{name: ".", type: :unspecified}]}, :invalid_question},
          {%{query() | questions: [%Question{name: ".", type: :a, class: 0}]}, :invalid_question},
          {%{query() | additional: [%Record{name: ".", type: :tsig, data: <<>>}]},
           :signed_message}
        ] do
      assert {:error, ^reason} = DNS.encode_query(request, 65_535)
    end

    assert {:error, :message_size} = DNS.encode_query(query(), 127)
  end

  test "P01 arbitrary DNS input returns a tagged result" do
    for size <- 0..512 do
      assert {tag, _} = Codec.decode(:crypto.strong_rand_bytes(size))
      assert tag in [:ok, :error]
    end
  end

  defp query(name \\ "Example.test."),
    do: %Message{rd: true, questions: [%Question{name: name, type: :a}]}
end
