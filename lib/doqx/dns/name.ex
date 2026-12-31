defmodule Doqx.DNS.Name do
  @moduledoc false

  # Names use the RFC 4343 text form: `\.` and `\\` inside a label, and `\DDD` for
  # other bytes that are not printable ASCII. 255 wire bytes fit in 1,020 characters.
  @max_text 1020

  # Bytes of all labels with their length bytes, without the root.
  @max_wire 254
  @max_pointers 16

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

  # `known` maps every offset where a name or the rest of one starts to
  # `{text, wire size without the root, pointers followed}`. A pointer takes the text
  # from there, so that many pointers to one name do not decode it again each time.
  # Known names end before the current one starts, which leaves two limits to check
  # when a pointer is followed: the size of the name and the number of pointers.
  def decode(packet, offset, limit, known) do
    {labels, last, next, rest} = labels(packet, offset, limit, known, [], @max_wire)
    {text, size, pointers} = rest
    name = IO.iodata_to_binary(join(labels, text))
    known = remember(labels, name, byte_size(text), size, pointers, Map.put(known, last, rest))
    {if(name == "", do: ".", else: name), next, known}
  end

  # Labels are returned last first, each with its offset and wire size.
  defp labels(packet, position, limit, known, acc, budget) when position < limit do
    case :binary.at(packet, position) do
      0 ->
        {acc, position, position + 1, {"", 0, 0}}

      size when size in 1..63 and size < budget and position + size + 1 < limit ->
        label = binary_part(packet, position + 1, size)
        label = if plain?(label), do: label, else: escape(label)
        acc = [{position, size + 1, label} | acc]
        labels(packet, position + size + 1, limit, known, acc, budget - size - 1)

      byte when byte >= 192 and position + 1 < limit ->
        pointer = (byte - 192) * 256 + :binary.at(packet, position + 1)

        case known do
          %{^pointer => {text, size, pointers}}
          when size <= budget and pointers < @max_pointers ->
            {acc, position, position + 2, {text, size, pointers + 1}}

          _ ->
            fail()
        end

      _ ->
        fail()
    end
  end

  defp labels(_, _, _, _, _, _), do: fail()

  defp join(labels, text),
    do: Enum.reduce(labels, [text], fn {_, _, label}, acc -> [label, "." | acc] end)

  defp remember([], _name, _length, _size, _pointers, known), do: known

  defp remember([{position, wire, label} | labels], name, length, size, pointers, known) do
    length = length + byte_size(label) + 1
    size = size + wire
    text = binary_part(name, byte_size(name), -length)
    known = Map.put(known, position, {text, size, pointers})
    remember(labels, name, length, size, pointers, known)
  end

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
        true -> <<?\\, ?0 + div(char, 100), ?0 + rem(div(char, 10), 10), ?0 + rem(char, 10)>>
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
