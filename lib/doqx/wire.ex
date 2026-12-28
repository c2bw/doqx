defmodule Doqx.Wire do
  @moduledoc false

  defstruct phase: :prefix, prefix: nil, remaining: 0, chunks: [], limit: 65_535

  def new(limit), do: %__MODULE__{limit: limit}

  def encode(dns, limit \\ 65_535)

  def encode(dns, limit)
      when is_binary(dns) and byte_size(dns) in 12..65_535 and byte_size(dns) <= limit do
    {:ok, [<<byte_size(dns)::16>>, dns]}
  end

  def encode(_, _), do: {:error, :message_size}

  def feed(state, <<>>), do: {:ok, state}

  def feed(%{phase: :prefix, prefix: nil} = state, <<first>>),
    do: {:ok, %{state | prefix: first}}

  def feed(%{phase: :prefix, prefix: nil} = state, <<size::16, rest::binary>>),
    do: body(state, size, rest)

  def feed(%{phase: :prefix, prefix: first} = state, <<second, rest::binary>>),
    do: body(state, first * 256 + second, rest)

  def feed(%{phase: :body, remaining: remaining}, chunk) when byte_size(chunk) > remaining,
    do: {:error, :surplus_bytes}

  def feed(%{phase: :body, remaining: remaining, chunks: chunks} = state, chunk) do
    left = remaining - byte_size(chunk)

    chunk =
      if :binary.referenced_byte_size(chunk) > 2 * byte_size(chunk),
        do: :binary.copy(chunk),
        else: chunk

    phase = if left == 0, do: :awaiting_fin, else: :body
    {:ok, %{state | phase: phase, remaining: left, chunks: [chunk | chunks]}}
  end

  def feed(%{phase: :awaiting_fin}, _), do: {:error, :surplus_bytes}
  def feed(%{phase: :done}, _), do: {:error, :surplus_bytes}

  def eof(%{phase: :awaiting_fin, chunks: chunks} = state) do
    {:ok, IO.iodata_to_binary(Enum.reverse(chunks)), %{state | phase: :done, chunks: []}}
  end

  def eof(%{phase: :prefix, prefix: nil}), do: {:error, :empty_stream}
  def eof(_state), do: {:error, :premature_fin}

  defp body(state, size, rest) when size >= 12 and size <= state.limit do
    feed(%{state | phase: :body, prefix: nil, remaining: size}, rest)
  end

  defp body(_state, size, _rest) when size < 12, do: {:error, :message_size}
  defp body(_state, _size, _rest), do: {:error, :local_message_limit}
end
