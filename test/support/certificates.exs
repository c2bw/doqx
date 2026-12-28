defmodule Doqx.TestCertificates do
  def create do
    dir =
      Path.join(System.tmp_dir!(), "doqx-" <> Base.url_encode64(:crypto.strong_rand_bytes(12)))

    ExUnit.Callbacks.on_exit(fn -> File.rm_rf!(dir) end)
    script = Path.expand("../../examples/certificates.sh", __DIR__)

    {_, 0} =
      System.cmd("sh", [script, dir], stderr_to_stdout: true, env: [{"DOQX_EXPIRED_CERT", "1"}])

    %{
      dir: dir,
      ca: Path.join(dir, "ca.pem"),
      cert: Path.join(dir, "server.pem"),
      key: Path.join(dir, "server-key.pem")
    }
  end
end
