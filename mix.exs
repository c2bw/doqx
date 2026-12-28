defmodule Doqx.MixProject do
  use Mix.Project

  @version "0.1.1"
  @source_url "https://github.com/c2bw/doqx"

  def project do
    [
      app: :doqx,
      version: @version,
      elixir: "~> 1.17",
      test_ignore_filters: [~r"test/support/"],
      description: "DNS over QUIC (RFC 9250) client and supervised listener",
      name: "DoQx",
      source_url: @source_url,
      deps: [
        {:quicx, "~> 0.1.3"},
        {:telemetry, "~> 1.3"},
        {:ex_doc, "~> 0.37", only: :dev, runtime: false}
      ],
      package: [
        licenses: ["MIT"],
        links: %{
          "GitHub" => @source_url,
          "Changelog" => "#{@source_url}/blob/main/CHANGELOG.md"
        },
        files: ~w(lib examples guides mix.exs LICENSE README.md CHANGELOG.md)
      ],
      docs: [
        main: "readme",
        source_ref: "v#{@version}",
        extras:
          ~w(README.md guides/architecture.md guides/operations.md guides/compliance.md guides/interop.md CHANGELOG.md LICENSE)
      ]
    ]
  end

  def application, do: [extra_applications: [:logger]]
end
