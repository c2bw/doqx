defmodule Doqx.Question do
  @moduledoc "A DNS question. Names are relative to the root and decoded with a trailing dot."
  @enforce_keys [:name, :type]
  defstruct [:name, :type, class: :in]

  @type t :: %__MODULE__{
          name: String.t(),
          type: Doqx.Record.rrtype(),
          class: Doqx.Record.rrclass()
        }
end
