Code.require_file("../examples/zone.exs", __DIR__)

defmodule Doqx.Bench do
  @moduledoc false
  alias Doqx.{Message, Record}

  defmodule Zone do
    @moduledoc false
    @behaviour Doqx.Handler

    def maximum_txt,
      do: List.duplicate(:binary.copy(<<"x">>, 255), 255) ++ [:binary.copy(<<"x">>, 180)]

    @impl true
    def handle_query(%{questions: [%{name: "max.test."}]} = query, _, _) do
      record = %Record{
        name: "max.test.",
        type: :txt,
        data: maximum_txt()
      }

      {:ok, Message.reply(query, answers: [record])}
    end

    def handle_query(query, context, state),
      do: Doqx.Example.Zone.handle_query(query, context, state)
  end

  def run(dir, seconds) do
    opts = [
      port: 0,
      certfile: Path.join(dir, "server.pem"),
      keyfile: Path.join(dir, "server-key.pem"),
      handler: {Zone, nil}
    ]

    {:ok, sup} = Supervisor.start_link([{Doqx.Listener, opts}], strategy: :one_for_one)
    [{_, listener, _, _}] = Supervisor.which_children(sup)
    {:ok, {_, port}} = Doqx.Listener.sockname(listener)

    connection = [port: port, bootstrap_ip: {127, 0, 0, 1}, ca_file: Path.join(dir, "ca.pem")]

    IO.inspect(
      %{
        elixir: System.version(),
        otp: :erlang.system_info(:system_version) |> List.to_string() |> String.trim(),
        quicx: Application.spec(:quicx, :vsn) |> List.to_string(),
        schedulers: System.schedulers_online(),
        hardware: cpu(),
        soak_seconds_per_run: seconds
      },
      label: "environment"
    )

    IO.inspect(sample(), label: "baseline")

    cold =
      Enum.map(1..40, fn _ ->
        {us, {:ok, client}} = :timer.tc(fn -> Doqx.connect("localhost", connection) end)
        :ok = Doqx.close(client)
        us
      end)

    cold_stats = percentiles(Enum.frequencies(cold), length(cold))

    cold_stats =
      Map.merge(cold_stats, %{
        handshakes: length(cold),
        handshakes_per_second: Float.round(length(cold) * 1_000_000 / Enum.sum(cold), 1)
      })

    IO.inspect(cold_stats, label: "cold handshake")

    for concurrency <- [1, 8, 32] do
      load(connection, concurrency, 3, 0, :warm)
    end

    load(connection, 32, 3, 0, :maximum)

    if seconds > 0 do
      for run <- 1..2 do
        IO.puts("mixed run #{run}")
        load(connection, 32, seconds, 100, :mixed)
        IO.inspect(sample(), label: "drained run #{run}")
      end
    end

    Supervisor.stop(sup)
    IO.inspect(sample(), label: "listener stopped")
  end

  defp load(connection, concurrency, seconds, interval, mode) do
    {:ok, client} = Doqx.connect("localhost", connection)
    start = System.monotonic_time(:millisecond)
    stats = %{elapsed: 0, latencies: %{}, ok: 0, timeout: 0, bad: 0}
    parent = self()
    sampling_ref = make_ref()
    sampler = spawn_link(fn -> sample_until(parent, sampling_ref, sample()) end)

    try do
      stats = batches(client, concurrency, start, seconds * 1_000, interval, mode, stats, 0)
      send(sampler, {:stop, sampling_ref})

      peak =
        receive do
          {^sampling_ref, peak} -> peak
        after
          1_000 -> raise "resource sampler did not stop"
        end

      report = stats |> Map.drop([:latencies]) |> Map.put(:peak, peak)
      result = Map.merge(report, percentiles(stats.latencies, stats.ok))

      IO.inspect(
        Map.merge(result, %{
          mode: mode,
          concurrency: concurrency,
          qps: Float.round(stats.ok * 1000 / max(stats.elapsed, 1), 1)
        }),
        label: "load"
      )

      if stats.bad != 0 or stats.timeout != 0, do: raise("workload returned failures")
    after
      Process.unlink(sampler)
      Process.exit(sampler, :shutdown)
      Doqx.close(client)
    end
  end

  defp sample_until(parent, ref, peak) do
    receive do
      {:stop, ^ref} -> send(parent, {ref, peak})
    after
      20 ->
        next = Map.merge(peak, sample(), fn _, a, b -> max(a, b) end)
        sample_until(parent, ref, next)
    end
  end

  defp batches(client, n, start, duration, interval, mode, stats, batch) do
    elapsed = System.monotonic_time(:millisecond) - start

    if elapsed < duration do
      tick = System.monotonic_time(:millisecond)

      stats =
        1..n
        |> Task.async_stream(
          fn i ->
            {name, type} = request(mode, batch + i)
            {us, result} = :timer.tc(fn -> Doqx.resolve(client, name, type, timeout: 3_000) end)
            {us, check(result, name, type)}
          end,
          max_concurrency: n,
          ordered: false,
          timeout: 5_000
        )
        |> Enum.reduce(stats, fn
          {:ok, {us, :ok}}, acc ->
            # Histogram bins are 10 microseconds wide.
            %{
              acc
              | ok: acc.ok + 1,
                latencies: Map.update(acc.latencies, div(us + 9, 10) * 10, 1, &(&1 + 1))
            }

          {:ok, {_, :timeout}}, acc ->
            %{acc | timeout: acc.timeout + 1}

          _, acc ->
            %{acc | bad: acc.bad + 1}
        end)

      sleep = interval - (System.monotonic_time(:millisecond) - tick)
      if sleep > 0, do: Process.sleep(sleep)
      batches(client, n, start, duration, interval, mode, stats, batch + 1)
    else
      %{stats | elapsed: elapsed}
    end
  end

  defp request(:maximum, _), do: {"max.test", :txt}
  defp request(:warm, _), do: {"example.test", :a}

  defp request(:mixed, i) do
    case rem(i, 8) do
      0 -> {"missing.test", :a}
      1 -> {"example.test", :txt}
      2 -> {"example.test", :aaaa}
      _ -> {"example.test", :a}
    end
  end

  defp check({:ok, %{answers: [%{data: {192, 0, 2, 1}}]}}, "example.test", :a), do: :ok

  defp check(
         {:ok, %{answers: [%{data: {0x2001, 0xDB8, 0, 0, 0, 0, 0, 1}}]}},
         "example.test",
         :aaaa
       ),
       do: :ok

  defp check({:ok, %{rcode: :nxdomain, authority: [%{type: :soa}]}}, "missing.test", :a), do: :ok

  defp check({:ok, %{answers: [%{data: txt}]}}, "example.test", :txt),
    do: if(txt == List.duplicate(:binary.copy(<<"x">>, 200), 8), do: :ok, else: :bad)

  defp check({:ok, %{answers: [%{data: txt}]}}, "max.test", :txt),
    do: if(txt == Zone.maximum_txt(), do: :ok, else: :bad)

  defp check({:error, %Doqx.Error{kind: :timeout}}, _, _), do: :timeout
  defp check(_, _, _), do: :bad

  defp percentiles(_, 0), do: %{}

  defp percentiles(histogram, count) do
    sorted = Enum.sort(histogram)

    Map.new([p50_us: 0.50, p95_us: 0.95, p99_us: 0.99], fn {key, p} ->
      {key, rank(sorted, ceil(count * p))}
    end)
  end

  defp rank([{us, n} | _], rank) when rank <= n, do: us
  defp rank([{_, n} | rest], rank), do: rank(rest, rank - n)

  defp sample do
    mailboxes =
      for pid <- Process.list(),
          {:message_queue_len, depth} <- [Process.info(pid, :message_queue_len)],
          reduce: 0 do
        max_depth -> max(max_depth, depth)
      end

    %{
      processes: :erlang.system_info(:process_count),
      max_mailbox: mailboxes,
      beam_binary_bytes: :erlang.memory(:binary),
      rss_kib: rss()
    }
  end

  defp cpu do
    case File.read("/proc/cpuinfo") do
      {:ok, info} ->
        case Regex.run(~r/^model name\s*:\s*(.+)$/m, info) do
          [_, model] -> model
          _ -> :unknown
        end

      _ ->
        :unknown
    end
  end

  defp rss do
    case File.read("/proc/self/status") do
      {:ok, info} ->
        case Regex.run(~r/^VmRSS:\s*(\d+)\s+kB/m, info) do
          [_, kib] -> String.to_integer(kib)
          _ -> 0
        end

      _ ->
        0
    end
  end
end

[dir | args] = System.argv()
Doqx.Bench.run(dir, args |> List.first("0") |> String.to_integer())
