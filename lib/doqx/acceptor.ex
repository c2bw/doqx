defmodule Doqx.Acceptor do
  @moduledoc """
  Decides which peers may use a `Doqx.Listener`, from its `:accept` option.

      defmodule MyApp.LocalOnly do
        @behaviour Doqx.Acceptor

        @impl true
        def accept({{10, _, _, _}, _port}, _state), do: :ok
        def accept(_peer, _state), do: :reject
      end

      {Doqx.Listener, accept: {MyApp.LocalOnly, nil}, ...}

  `c:accept/2` runs once for each connection, after its QUIC handshake and before any
  query is read. `:reject` closes the connection at once, with the DoQ code for an
  unspecified error (5). So does a callback that raises, exits, throws or returns
  anything else, which is also logged, without the peer's address.

  ## Counting connections

  The callback runs in the process that owns the connection. That process lives for
  as long as the connection is open, and ends right after a rejection. To limit
  connections per address, count its PID with a monitor, or register it in a
  `Registry`, which does the same:

      def accept({ip, _port}, _state) do
        {:ok, _} = Registry.register(MyApp.Connections, ip, nil)
        if Registry.count_match(MyApp.Connections, ip, :_) <= 20, do: :ok, else: :reject
      end

  An IPv6 client usually has a whole /64 to choose addresses from, so count that prefix
  instead of the address.

  ## Limits

  Only accepted connections count towards `:max_connections`. While the callback runs, a
  connection uses separate room for `:max_pending_handshakes` connections. Nothing
  interrupts a slow callback, so return quickly. A rejected peer still costs a
  handshake. Use a firewall as well where you can.

  The address is checked once. QUIC lets a client move an open connection to another
  address, for example when it changes networks, and the callback does not run again.
  """

  @doc """
  Returns `:ok` to serve the peer or `:reject` to close its connection.

  `peer` is the value handlers get as `:peer` in their context. It is `nil` when the
  connection ended before its address could be read. On a listener bound to an IPv6
  wildcard address, IPv4 peers have IPv4-mapped addresses, such as
  `{0, 0, 0, 0, 0, 0xFFFF, 0xC000, 0x0201}` for 192.0.2.1.
  """
  @callback accept(peer :: {:inet.ip_address(), :inet.port_number()} | nil, state :: term()) ::
              :ok | :reject
end
