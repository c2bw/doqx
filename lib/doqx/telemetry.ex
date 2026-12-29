defmodule Doqx.Telemetry do
  @moduledoc false

  def now, do: System.monotonic_time()

  def stop(scope, started, result, metadata, bytes \\ 0) do
    outcome =
      case result do
        {:ok, _} -> :ok
        :rejected -> :rejected
        {:error, %Doqx.Error{kind: kind}} -> kind
        _ -> :error
      end

    :telemetry.execute(
      [:doqx, scope, :stop],
      %{duration: now() - started, count: 1, bytes: bytes},
      Map.put(metadata, :outcome, outcome)
    )
  end
end
