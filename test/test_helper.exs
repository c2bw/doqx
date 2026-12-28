Code.require_file("support/certificates.exs", __DIR__)
Code.require_file("support/peer.exs", __DIR__)
ExUnit.start(exclude: [:interop, :soak])
