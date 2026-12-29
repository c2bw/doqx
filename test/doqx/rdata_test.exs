defmodule Doqx.RdataTest do
  use ExUnit.Case, async: true

  alias Doqx.{DNS, Message, Question, Record}
  alias Doqx.DNS.Codec

  # The question name "a.test." is at offset 12 and its parent "test." at 14, so the
  # RDATA of the first record starts at 36.
  @a_test <<1, "a", 4, "test", 0>>
  @test <<4, "test", 0>>
  @owner <<0xC00C::16>>
  @parent <<0xC00E::16>>

  # {type, compressed RDATA, expanded RDATA}
  @cases [
    {17, <<0xC00C::16, 1, "t", 0xC00E::16>>, <<@a_test::binary, 1, "t", @test::binary>>},
    {14, <<@owner::binary, @parent::binary>>, <<@a_test::binary, @test::binary>>},
    {18, <<1::16, @owner::binary>>, <<1::16, @a_test::binary>>},
    {21, <<10::16, @owner::binary>>, <<10::16, @a_test::binary>>},
    {26, <<10::16, @owner::binary, @parent::binary>>, <<10::16, @a_test::binary, @test::binary>>},
    {30, <<@owner::binary, 0x40, 1, 0, 2>>, <<@a_test::binary, 0x40, 1, 0, 2>>},
    {36, <<10::16, @owner::binary>>, <<10::16, @a_test::binary>>},
    {35, <<1::16, 2::16, 1, "s", 3, "SIP", 0, @owner::binary>>,
     <<1::16, 2::16, 1, "s", 3, "SIP", 0, @a_test::binary>>},
    {3, @owner, @a_test},
    {4, @owner, @a_test},
    {7, @owner, @a_test},
    {8, @owner, @a_test},
    {9, @owner, @a_test}
  ]

  for {type, compressed, expanded} <- @cases do
    test "D05 type #{type} is expanded on decode and written uncompressed" do
      {type, expanded} = {unquote(type), unquote(expanded)}

      for rdata <- [unquote(compressed), expanded] do
        assert {:ok, %{answers: [%{data: ^expanded}]} = message} =
                 Codec.decode(response([{type, rdata}]))

        assert {:ok, bytes} = Codec.encode(message)
        assert String.ends_with?(bytes, <<byte_size(expanded)::16, expanded::binary>>)
        assert {:ok, ^message} = Codec.decode(bytes)
      end
    end

    test "D05 type #{type} is never encoded with a pointer or a length mismatch" do
      {type, expanded} = {unquote(type), unquote(expanded)}

      for data <- [
            unquote(compressed),
            binary_part(expanded, 0, byte_size(expanded) - 5),
            <<>>,
            :not_binary,
            {1, "a.test."}
          ] do
        assert {:error, reason} = encode(type, data)
        assert reason in [:invalid_name, :invalid_rdata]
      end

      # Whatever follows the name of an NXT record is its bitmap.
      if type != 30, do: assert({:error, :invalid_rdata} = encode(type, expanded <> <<0>>))
    end

    test "D05 malformed type #{type} is an error on decode" do
      {type, compressed} = {unquote(type), unquote(compressed)}
      prefix = binary_part(compressed, 0, prefix_size(type))

      # A pointer to itself, forwards, into the header, and to the middle of a label.
      self = 36 + byte_size(prefix)

      for target <- [self, self + 2, 0x3FFF, 0, 11, 13] do
        assert {:error, :invalid_name} =
                 Codec.decode(response([{type, <<prefix::binary, 3::2, target::14>>}]))
      end

      # RDLENGTH one too short, and trailing bytes.
      short = binary_part(compressed, 0, byte_size(prefix) + 1)
      assert {:error, _} = Codec.decode(response([{type, short}]))
      assert {:error, _} = Codec.decode(response([{type, <<>>}]))

      if type != 30,
        do: assert({:error, _} = Codec.decode(response([{type, compressed <> <<0>>}])))

      # RDLENGTH past the end of the message.
      packet = response([{type, compressed}])
      assert {:error, _} = Codec.decode(binary_part(packet, 0, byte_size(packet) - 1))
    end
  end

  test "D05 names in a record may not run into the next one" do
    # RDLENGTH ends inside the name, whose remaining bytes follow.
    record = <<@owner::binary, 7::16, 1::16, 0::32, 3::16, @a_test::binary>>
    <<head::binary-6, _::16, rest::binary>> = response([])

    assert {:error, :invalid_name} =
             Codec.decode(<<head::binary, 1::16, rest::binary, record::binary>>)
  end

  test "D05 names over 255 bytes are an error, also when only expansion makes them so" do
    label = <<63, 0::63*8>>
    longest = <<label::binary, label::binary, label::binary, 61, 0::61*8, 0>>
    assert byte_size(longest) == 255
    assert {:ok, %{answers: [%{data: ^longest}]}} = Codec.decode(response([{7, longest}]))
    assert {:ok, _} = encode(7, longest)

    too_long = <<label::binary, label::binary, label::binary, 62, 0::62*8, 0>>
    assert {:error, :invalid_name} = Codec.decode(response([{7, too_long}]))
    assert {:error, :invalid_name} = encode(7, too_long)

    assert {:error, :invalid_name} =
             Codec.decode(response([{7, longest}, {7, <<1, "x", 0xC000 + 36::16>>}]))
  end

  test "D05 other names may point into an expanded record" do
    # "t.test." inside the RP data starts at offset 38.
    assert {:ok, %{answers: [_, %{type: :cname, data: "t.test."}]}} =
             Codec.decode(
               response([
                 {17, <<@owner::binary, 1, "t", @parent::binary>>},
                 {5, <<0xC000 + 38::16>>}
               ])
             )
  end

  test "D05 expansion may not outgrow a DNS message" do
    name = <<:binary.copy(<<63, 0::63*8>>, 3)::binary, 0>>
    pointers = &[{7, name} | List.duplicate({7, <<0xC000 + 36::16>>}, &1)]
    assert {:ok, %{answers: answers}} = Codec.decode(response(pointers.(300)))
    assert length(answers) == 301
    assert {:error, :message_size} = Codec.decode(response(pointers.(500)))
  end

  test "D05 a pointer inside the RDATA itself is not encoded" do
    for {type, prefix} <- [{14, <<>>}, {17, <<>>}, {26, <<1::16>>}] do
      data = <<prefix::binary, @a_test::binary, 3::2, byte_size(prefix)::14>>
      assert {:error, :invalid_rdata} = encode(type, data)
    end
  end

  test "D05 SIG remains unsupported" do
    assert {:error, :signed_message} = Codec.decode(response([{24, @a_test}]))
    assert {:error, :signed_message} = encode(24, @a_test)
  end

  test "D05 a query may carry these records and is answered over DoQ rules" do
    <<_::16, _flags::16, counts::binary-8, rest::binary>> =
      response([{17, <<@owner::binary, @parent::binary>>}])

    <<qd::16, an::16, ns::16, _::16>> = counts
    query = <<0::16, 0x0100::16, qd::16, 0::16, ns::16, an::16, rest::binary>>
    data = @a_test <> @test
    assert {:ok, %{additional: [%{type: 17, data: ^data}]} = message} = DNS.decode_request(query)
    assert {:ok, _} = DNS.encode_query(message, 65_535)
  end

  test "P02 random compression always yields the uncompressed RDATA" do
    :rand.seed(:exsss, {9, 2, 50})

    for _ <- 1..2_000 do
      specs = for _ <- 1..:rand.uniform(6), do: random_record()
      plain = for {type, parts} <- specs, do: {type, Enum.map_join(parts, &uncompressed/1)}
      packed = for {type, parts} <- specs, do: {type, Enum.map_join(parts, &compressed/1)}
      expected = Enum.map(plain, &elem(&1, 1))

      assert {:ok, message} = Codec.decode(response(packed))
      assert Enum.map(message.answers, & &1.data) == expected
      assert {:ok, ^message} = Codec.decode(response(plain))
      assert {:ok, bytes} = Codec.encode(message)
      assert {:ok, ^message} = Codec.decode(bytes)
    end
  end

  test "P02 mutated messages give a result that survives another round trip" do
    :rand.seed(:exsss, {9, 2, 51})
    seeds = [response(for {type, rdata, _} <- @cases, do: {type, rdata})]
    seeds = seeds ++ for {type, rdata, _} <- @cases, do: response([{type, rdata}])

    decoded =
      for _ <- 1..1_500, seed <- seeds, reduce: 0 do
        decoded ->
          case Codec.decode(mutate(seed)) do
            {:ok, message} ->
              case Codec.encode(message) do
                {:ok, bytes} -> assert {:ok, ^message} = Codec.decode(bytes)
                {:error, reason} -> assert reason == :message_size
              end

              decoded + 1

            {:error, reason} ->
              assert is_atom(reason)
              decoded
          end
      end

    assert decoded > 1_000
  end

  defp mutate(packet) do
    Enum.reduce(1..:rand.uniform(4), packet, fn _, packet ->
      at = :rand.uniform(byte_size(packet)) - 1
      <<head::binary-size(^at), _, tail::binary>> = packet

      case :rand.uniform(4) do
        1 -> <<head::binary, :rand.uniform(256) - 1, tail::binary>>
        2 -> <<head::binary, 0xC0, :rand.uniform(64) - 1, tail::binary>>
        3 -> <<head::binary, :rand.uniform(40) - 1, tail::binary>>
        4 -> if at > 12, do: head <> tail, else: packet
      end
    end)
  end

  @layouts %{
    3 => [:name],
    4 => [:name],
    7 => [:name],
    8 => [:name],
    9 => [:name],
    14 => [:name, :name],
    17 => [:name, :name],
    18 => [2, :name],
    21 => [2, :name],
    26 => [2, :name, :name],
    30 => [:name, 4],
    36 => [2, :name]
  }

  defp random_record do
    {type, layout} = Enum.random(@layouts)

    parts =
      for part <- layout do
        if part == :name,
          do: {random_labels(), Enum.random([<<0>>, @owner, @parent])},
          else: :rand.bytes(part)
      end

    {type, parts}
  end

  defp random_labels do
    for _ <- 1..:rand.uniform(4), into: <<>> do
      size = :rand.uniform(20)
      <<size, :rand.bytes(size)::binary>>
    end
  end

  defp compressed({labels, ending}), do: labels <> ending
  defp compressed(bytes), do: bytes
  defp uncompressed({labels, @owner}), do: labels <> @a_test
  defp uncompressed({labels, @parent}), do: labels <> @test
  defp uncompressed({labels, <<0>>}), do: labels <> <<0>>
  defp uncompressed(bytes), do: bytes

  defp prefix_size(35), do: 11
  defp prefix_size(type) when type in [18, 21, 26, 36], do: 2
  defp prefix_size(_), do: 0

  defp encode(type, data) do
    Codec.encode(%Message{
      qr: true,
      questions: [%Question{name: "a.test.", type: type}],
      answers: [%Record{name: "a.test.", type: type, data: data}]
    })
  end

  defp response(records) do
    body =
      for {type, rdata} <- records, into: <<>> do
        <<@owner::binary, type::16, 1::16, 60::32, byte_size(rdata)::16, rdata::binary>>
      end

    <<0::16, 0x8180::16, 1::16, length(records)::16, 0::32, @a_test::binary, 1::16, 1::16,
      body::binary>>
  end
end
