defmodule Doqx.Handler do
  @moduledoc """
  Application callback for a decoded DNS query.

  Each invocation runs in its own process under the supplied monotonic deadline
  (in milliseconds). Use application processes for state shared between calls.
  The context excludes transport handles and exposes only a request reference,
  deadline and the peer address when available.
  """

  @type context :: %{
          request_ref: reference(),
          deadline: integer(),
          peer: {:inet.ip_address(), :inet.port_number()} | nil
        }

  @callback handle_query(Doqx.Message.t(), context(), term()) ::
              {:ok, Doqx.Message.t()} | {:error, Doqx.Message.rcode()}
end
