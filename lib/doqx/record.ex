defmodule Doqx.Record do
  @moduledoc """
  A DNS resource record.

  A and AAAA use IP tuples. NS, CNAME, PTR and DNAME use absolute names. MX
  uses `{preference, exchange}`, SRV uses `{priority, weight, port, target}`,
  TXT uses a list of binaries, and SOA uses
  `{mname, rname, serial, refresh, retry, expire, minimum}`. Other supported
  types use wire-format RDATA, in which names are never compressed: decoding writes
  them out in full, and encoding refuses compression pointers in the types that
  RFC 3597 §4 lists. TTL is in seconds.
  """
  @enforce_keys [:name, :type, :data]
  defstruct [:name, :type, :data, class: :in, ttl: 0]

  @type rrtype :: atom() | 1..65_535
  @type rrclass :: :in | :ch | :hs | :any | 1..65_535
  @type data :: binary() | :inet.ip_address() | [binary()] | tuple()
  @type t :: %__MODULE__{
          name: String.t(),
          type: rrtype(),
          class: rrclass(),
          ttl: non_neg_integer(),
          data: data()
        }
end
