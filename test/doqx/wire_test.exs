defmodule Doqx.WireTest do
  use ExUnit.Case, async: true
  alias Doqx.Wire

  @golden Base.decode16!("001D000001000001000000000000076578616D706C6503636F6D0000010001")

  test "W01/P01 golden frame survives all split positions and randomized partitions" do
    <<_::16, dns::binary>> = @golden
    assert {:ok, frame} = Wire.encode(dns)
    assert IO.iodata_to_binary(frame) == @golden

    for at <- 0..byte_size(@golden) do
      <<left::binary-size(^at), right::binary>> = @golden
      assert decode([left, right]) == dns
    end

    assert decode(for <<byte <- @golden>>, do: <<byte>>) == dns
    :rand.seed(:exsss, {1, 21, 33})

    for size <- 12..100 do
      dns = :crypto.strong_rand_bytes(size)
      {:ok, frame} = Wire.encode(dns)
      assert decode(partition(IO.iodata_to_binary(frame))) == dns
    end
  end

  test "W02 encoding enforces exact size boundaries" do
    for size <- [0, 11, 65_536],
        do: assert(Wire.encode(:binary.copy(<<0>>, size)) == {:error, :message_size})

    for size <- [12, 255, 256, 65_535] do
      bytes = :binary.copy(<<0>>, size)
      assert {:ok, [<<^size::16>>, ^bytes]} = Wire.encode(bytes)
    end
  end

  test "W03 partial, absent, complete without FIN, and surplus frames" do
    assert Wire.eof(Wire.new(65_535)) == {:error, :empty_stream}

    for size <- [1, 2, 10] do
      assert {:ok, state} = Wire.feed(Wire.new(65_535), binary_part(@golden, 0, size))
      assert Wire.eof(state) == {:error, :premature_fin}
    end

    assert {:ok, %{phase: :awaiting_fin} = pending} = Wire.feed(Wire.new(65_535), @golden)
    assert {:error, :surplus_bytes} = Wire.feed(pending, <<0>>)
    assert {:error, :surplus_bytes} = Wire.feed(Wire.new(65_535), @golden <> @golden)
    assert {:error, :local_message_limit} = Wire.feed(Wire.new(28), @golden)
  end

  defp decode(chunks) do
    state =
      Enum.reduce(chunks, Wire.new(65_535), fn chunk, state ->
        assert {:ok, state} = Wire.feed(state, chunk)
        state
      end)

    assert {:ok, dns, %{phase: :done}} = Wire.eof(state)
    dns
  end

  defp partition(<<>>), do: []

  defp partition(bytes) do
    size = min(byte_size(bytes), :rand.uniform(8))
    <<head::binary-size(^size), rest::binary>> = bytes
    [head | partition(rest)]
  end
end
