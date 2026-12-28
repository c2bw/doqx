defmodule Doqx do
  @moduledoc "Client API for authenticated, single-response DNS over dedicated QUIC connections."

  alias Doqx.{Client, Error, Message}

  @type client :: GenServer.server()
  @type result :: {:ok, Message.t()} | {:error, Error.t()}

  @doc "Establishes an authenticated connection owned by the creating process's lifetime."
  @spec connect(String.t() | :inet.ip_address(), keyword()) :: {:ok, pid()} | {:error, Error.t()}
  def connect(host, opts \\ []), do: Client.connect(host, opts)

  @doc "Builds and issues a standard DNS question. Class defaults to IN and RD defaults to true."
  @spec resolve(client(), String.t(), Doqx.Record.rrtype(), keyword()) :: result()
  def resolve(client, name, type, opts \\ []), do: Client.resolve(client, name, type, opts)

  @doc "Issues a validated query on a new stream of an existing connection."
  @spec query(client(), Message.t(), keyword()) :: result()
  def query(client, message, opts \\ []), do: Client.query(client, message, opts)

  @doc "Closes the connection and abandons outstanding queries. Safe to repeat."
  @spec close(client()) :: :ok
  def close(client), do: Client.close(client)
end
