defmodule Doqx.Error do
  @moduledoc """
  A local, transport or protocol failure. DNS response codes belong to `Doqx.Message`.

  `:reason` gives the cause within a `:kind`. The most useful ones to act on:

  * `:invalid_options` — `:option` names the first unknown, repeated or invalid
    option
  * `:tls` — a certificate file problem such as `:cert_unreadable` or
    `:key_mismatch`, or a TLS alert such as `:unknown_ca` (untrusted issuer) or
    `:bad_certificate` (which includes a certificate for another name). See
    `t:Quicx.Error.tls_detail/0`
  * `:transport` — `:host_lookup_failed`, or a socket error such as `:eaddrinuse`
    or `:eacces` when a listener cannot bind
  """
  defexception [:kind, :stage, :code, :reason, :option]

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
          reason: atom() | nil,
          option: atom() | nil
        }

  @impl true
  def message(%{kind: :invalid_options, option: option}) when option != nil,
    do: "Doqx option #{inspect(option)} is unknown, repeated or invalid"

  def message(error), do: "Doqx #{error.kind} during #{error.stage} (#{error.reason})"

  @doc false
  def new(kind, stage, reason, code \\ nil) do
    %__MODULE__{kind: kind, stage: stage, reason: reason, code: code}
  end

  @doc false
  def invalid_option(option),
    do: %{new(:invalid_options, :options, :invalid_options) | option: option}

  @doc false
  def protocol(stage, reason), do: new(:protocol, stage, reason, 2)

  @doc false
  def peer_code(code, allowed), do: if(code in allowed, do: code, else: 5)
end
