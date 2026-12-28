defmodule Doqx.DNS.Codes do
  @moduledoc false

  @types [
    a: 1,
    ns: 2,
    cname: 5,
    soa: 6,
    ptr: 12,
    mx: 15,
    txt: 16,
    aaaa: 28,
    srv: 33,
    naptr: 35,
    dname: 39,
    opt: 41,
    ds: 43,
    sshfp: 44,
    rrsig: 46,
    nsec: 47,
    dnskey: 48,
    nsec3: 50,
    nsec3param: 51,
    tlsa: 52,
    svcb: 64,
    https: 65,
    tsig: 250,
    ixfr: 251,
    axfr: 252,
    any: 255,
    caa: 257
  ]
  @classes [in: 1, ch: 3, hs: 4, any: 255]
  @rcodes [noerror: 0, formerr: 1, servfail: 2, nxdomain: 3, notimp: 4, refused: 5, badvers: 16]
  @opcodes [query: 0]

  for {function, pairs} <- [type: @types, class: @classes, rcode: @rcodes, opcode: @opcodes] do
    for {key, value} <- pairs do
      def unquote(function)(unquote(key)), do: unquote(value)
    end

    def unquote(function)(value) when is_integer(value), do: value
    def unquote(function)(_), do: :invalid

    inverse = :"decode_#{function}"

    for {key, value} <- pairs do
      def unquote(inverse)(unquote(value)), do: unquote(key)
    end

    def unquote(inverse)(value), do: value
  end
end
