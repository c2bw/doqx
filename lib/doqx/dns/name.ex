defmodule Doqx.DNS.Name do
  @moduledoc false

  # Names use the RFC 4343 text form: `\.` and `\\` inside a label, and `\DDD` for
  # other bytes that are not printable ASCII. 255 wire bytes fit in 1,020 characters.
  @max_text 1020

  def encode("."), do: <<0>>

  def encode(name) when is_binary(name) and byte_size(name) in 1..@max_text do
    labels =
      case :binary.match(name, "\\") do
        :nomatch -> split(name)
        _ -> unescape(name, <<>>, [])
      end

    wire =
      Enum.map(labels, fn label ->
        size = byte_size(label)
        if size not in 1..63, do: fail()
        [<<size>>, label]
      end)

    if IO.iodata_length(wire) >= 255, do: fail()
    [wire, <<0>>]
  end

  def encode(_), do: fail()

  def equal?(a, b) do
    normalize(a) == normalize(b)
  end

  defp normalize(name) do
    for <<char <- IO.iodata_to_binary(encode(name))>>, into: <<>> do
      if char in ?A..?Z, do: <<char + 32>>, else: <<char>>
    end
  end

  def decode(packet, offset, limit, known) do
    {labels, next, seen} = labels(packet, offset, limit, known, [], nil, 255, 16, [])
    name = IO.iodata_to_binary([Enum.reverse(labels), "."])
    {name, next, Enum.reduce(seen, known, &MapSet.put(&2, &1))}
  end

  defp labels(packet, position, limit, known, acc, resume, budget, depth, seen)
       when position < limit and budget > 0 do
    case :binary.at(packet, position) do
      0 ->
        {acc, resume || position + 1, mark(seen, resume, position)}

      size when size in 1..63 and size < budget and position + size + 1 < limit ->
        label = binary_part(packet, position + 1, size)
        label = if plain?(label), do: label, else: escape(label)
        acc = if acc == [], do: [label], else: [label, "." | acc]

        labels(
          packet,
          position + size + 1,
          limit,
          known,
          acc,
          resume,
          budget - size - 1,
          depth,
          mark(seen, resume, position)
        )

      byte when byte >= 192 and depth > 0 and position + 1 < limit ->
        pointer = (byte - 192) * 256 + :binary.at(packet, position + 1)
        if pointer >= position or not MapSet.member?(known, pointer), do: fail()

        labels(
          packet,
          pointer,
          position,
          known,
          acc,
          resume || position + 2,
          budget,
          depth - 1,
          mark(seen, resume, position)
        )

      _ ->
        fail()
    end
  end

  defp labels(_, _, _, _, _, _, _, _, _), do: fail()
  defp mark(seen, nil, position), do: [position | seen]
  defp mark(seen, _, _), do: seen

  defp split(name) do
    labels = :binary.split(name, ".", [:global])
    labels = if List.last(labels) == "", do: Enum.drop(labels, -1), else: labels
    if Enum.all?(labels, &plain?/1), do: labels, else: fail()
  end

  defp unescape(<<>>, <<>>, [_ | _] = labels), do: Enum.reverse(labels)
  defp unescape(<<>>, label, labels), do: Enum.reverse([label | labels])
  defp unescape(<<".", rest::binary>>, label, labels), do: unescape(rest, <<>>, [label | labels])

  defp unescape(<<"\\", a, b, c, rest::binary>>, label, labels)
       when a in ?0..?2 and b in ?0..?9 and c in ?0..?9 do
    byte = (a - ?0) * 100 + (b - ?0) * 10 + (c - ?0)
    if byte > 255, do: fail()
    unescape(rest, <<label::binary, byte>>, labels)
  end

  defp unescape(<<"\\", char, rest::binary>>, label, labels)
       when char in 33..126 and char not in ?0..?9,
       do: unescape(rest, <<label::binary, char>>, labels)

  defp unescape(<<char, rest::binary>>, label, labels) when char in 33..126 and char != ?\\,
    do: unescape(rest, <<label::binary, char>>, labels)

  defp unescape(_, _, _), do: fail()

  defp escape(label) do
    for <<char <- label>>, into: <<>> do
      cond do
        char in [?., ?\\] -> <<?\\, char>>
        char in 33..126 -> <<char>>
        true -> "\\" <> String.pad_leading(Integer.to_string(char), 3, "0")
      end
    end
  end

  # Whether the label reads the same in text and wire form.
  defp plain?(<<>>), do: true

  defp plain?(<<char, rest::binary>>) when char in 33..126 and char not in [?., ?\\],
    do: plain?(rest)

  defp plain?(_), do: false

  defp fail, do: throw({:dns, :invalid_name})
end
