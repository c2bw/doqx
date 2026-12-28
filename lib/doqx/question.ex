defmodule Doqx.Question do
  @moduledoc ~S"""
  A DNS question. Names are relative to the root and decoded with a trailing dot.

  Inside a label, `\.` is a dot, `\\` a backslash and `\DDD` any other byte that
  is not printable ASCII, as in `john\.doe.example.com.`.
  """
  @enforce_keys [:name, :type]
  defstruct [:name, :type, class: :in]

  @type t :: %__MODULE__{
          name: String.t(),
          type: Doqx.Record.rrtype(),
          class: Doqx.Record.rrclass()
        }
end
