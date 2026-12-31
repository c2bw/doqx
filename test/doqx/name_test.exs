defmodule Doqx.NameTest do
  use ExUnit.Case, async: true

  alias Doqx.DNS.{Codec, Name}

  # Decodes names label by label and follows every pointer, without reusing anything.
  defmodule Plain do
    def decode(packet, offset, limit, known) do
      {labels, next, seen} = walk(packet, offset, limit, known, [], nil, 255, 16, [])
      name = Enum.map_join(Enum.reverse(labels), &(text(&1) <> "."))
      {if(name == "", do: ".", else: name), next, Enum.into(seen, known)}
    end

    defp walk(packet, at, limit, known, labels, next, budget, jumps, seen)
         when at < limit and budget > 0 do
      seen = if next, do: seen, else: [at | seen]

      case binary_part(packet, at, byte_size(packet) - at) do
        <<0, _::binary>> ->
          {labels, next || at + 1, seen}

        <<0::2, size::6, label::binary-size(size), _::binary>> when at + size + 1 < limit ->
          labels = [label | labels]
          walk(packet, at + size + 1, limit, known, labels, next, budget - size - 1, jumps, seen)

        <<3::2, to::14, _::binary>> when jumps > 0 and at + 1 < limit and to < at ->
          if to not in known, do: throw({:dns, :invalid_name})
          walk(packet, to, at, known, labels, next || at + 2, budget, jumps - 1, seen)

        _ ->
          throw({:dns, :invalid_name})
      end
    end

    defp walk(_, _, _, _, _, _, _, _, _), do: throw({:dns, :invalid_name})

    defp text(label) do
      for <<byte <- label>>, into: "" do
        cond do
          byte in ~c".\\" -> <<?\\, byte>>
          byte in 33..126 -> <<byte>>
          true -> "\\" <> String.pad_leading("#{byte}", 3, "0")
        end
      end
    end
  end

  test "random names and pointers decode as if every pointer was followed" do
    :rand.seed(:exsss, {1, 2, 3})

    results =
      for _ <- 1..20_000, result <- compare(packet(:rand.uniform(12))), reduce: %{} do
        counts -> Map.update(counts, result, 1, &(&1 + 1))
      end

    # Both outcomes have to be common for the comparison to mean anything.
    assert results[:ok] > 20_000
    assert results[:error] > 2_000
  end

  test "a chain of 16 pointers is accepted and one of 17 is not" do
    chain = fn count ->
      pointers = for n <- 1..count, do: <<0xC000 + if(n == 1, do: 0, else: 3 + 2 * (n - 2))::16>>
      IO.iodata_to_binary([<<1, ?a, 0>>, pointers])
    end

    assert List.duplicate(:ok, 17) == compare(chain.(16))
    assert List.duplicate(:ok, 17) ++ [:error] == compare(chain.(17))
  end

  test "a name reached through a pointer has at most 255 bytes" do
    # 192 bytes of labels, to which 62 more can be added.
    long = <<:binary.copy(<<63, 0::504>>, 3)::binary, 0>>
    assert [:ok, :ok] == compare(<<long::binary, 61, 0::488, 0xC000::16>>)
    assert [:ok, :error] == compare(<<long::binary, 62, 0::496, 0xC000::16>>)
  end

  test "many pointers to one name cost little more than many short names" do
    name = <<:binary.copy(<<1, 0>>, 126)::binary, 0>>

    records = fn owner ->
      :binary.copy(<<owner::binary, 5::16, 1::16, 0::32, 2::16, 0xC00C::16>>, 1000)
    end

    reply =
      &<<0::16, 0x8180::16, 1::16, 1000::16, 0::32, &1::binary, 1::16, 1::16,
        records.(<<0xC00C::16>>)::binary>>

    assert reductions(reply.(name)) < 2 * reductions(reply.(<<1, ?a, 0>>)) + 50_000
  end

  defp reductions(packet) do
    {:reductions, before} = Process.info(self(), :reductions)
    assert {:ok, %{answers: answers}} = Codec.decode(packet)
    {:reductions, later} = Process.info(self(), :reductions)
    assert length(answers) == 1000
    later - before
  end

  # Decodes the names of a packet one after the other, up to the first error.
  defp compare(packet), do: compare(packet, 0, %{}, MapSet.new())
  defp compare(packet, at, _, _) when at >= byte_size(packet), do: []

  defp compare(packet, at, known, plain_known) do
    # Names in RDATA end before the packet does.
    limit = byte_size(packet)
    expected = run(Plain, packet, at, limit, plain_known)

    case run(Name, packet, at, limit, known) do
      {name, next, known} ->
        assert {^name, ^next, plain_known} = expected
        assert MapSet.new(Map.keys(known)) == plain_known
        [:ok | compare(packet, next, known, plain_known)]

      error ->
        assert error == expected
        [:error]
    end
  end

  defp run(module, packet, at, limit, known) do
    module.decode(packet, at, limit, known)
  catch
    {:dns, reason} -> reason
  end

  defp packet(names) do
    {packet, _} =
      Enum.reduce(1..names, {<<>>, []}, fn n, {packet, offsets} ->
        labels = for _ <- 1..Enum.random([1, 1, 2, 4, 30])//1, :rand.uniform(4) > 1, do: label()

        {packet, offsets} =
          Enum.reduce(labels, {packet, offsets}, fn label, {packet, offsets} ->
            {<<packet::binary, byte_size(label), label::binary>>, [byte_size(packet) | offsets]}
          end)

        {<<packet::binary, if(n == 1, do: <<0>>, else: ending(packet, offsets))::binary>>,
         [byte_size(packet) | offsets]}
      end)

    case :rand.uniform(10) do
      1 -> binary_part(packet, 0, :rand.uniform(byte_size(packet)))
      _ -> packet
    end
  end

  defp label do
    size = Enum.random([1, 1, 1, 2, 2, 3, 3, 5, 5, 20, 63])

    case :rand.uniform(3) do
      1 -> :rand.bytes(size)
      2 -> :binary.copy(<<Enum.random(~c"aB.\\ ")>>, size)
      3 -> :binary.copy("x", size)
    end
  end

  defp ending(packet, offsets) do
    case :rand.uniform(40) do
      1 -> <<3::2, :rand.uniform(byte_size(packet) + 4)::14>>
      2 -> <<Enum.random(64..191)>>
      n when n < 28 -> <<3::2, Enum.random(offsets)::14>>
      _ -> <<0>>
    end
  end
end
