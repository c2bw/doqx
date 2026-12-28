defmodule Doqx.Error do
  @moduledoc "A local, transport or protocol failure. DNS response codes belong to Doqx.Message."
  defexception [:kind, :stage, :code, :reason]

  @type kind ::
          :invalid_query
          | :invalid_options
          | :unsupported
          | :timeout
          | :cancelled
          | :overloaded
          | :closed
          | :tls
          | :alpn
          | :transport
          | :protocol
          | :internal
  @type t :: %__MODULE__{
          kind: kind(),
          stage: atom(),
          code: 0..5 | nil,
          reason: atom() | nil
        }

  @impl true
  def message(error), do: "Doqx #{error.kind} during #{error.stage} (#{error.reason})"

  @doc false
  def new(kind, stage, reason, code \\ nil) do
    %__MODULE__{kind: kind, stage: stage, reason: reason, code: code}
  end

  @doc false
  def protocol(stage, reason), do: new(:protocol, stage, reason, 2)

  @doc false
  def peer_code(code, allowed), do: if(code in allowed, do: code, else: 5)
end
