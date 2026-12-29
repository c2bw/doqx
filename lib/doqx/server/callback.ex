defmodule Doqx.Server.Callback do
  @moduledoc false

  require Logger

  # Exception messages, exit reasons and arguments can contain query data or peer
  # addresses, so log only what failed and where.
  def log_failure(role, module, kind, reason, stacktrace) do
    failure =
      case kind do
        :error -> "raised #{inspect(Exception.normalize(:error, reason, stacktrace).__struct__)}"
        :exit -> "exited"
        :throw -> "threw a value"
      end

    stacktrace =
      Enum.map(stacktrace, fn
        {m, f, args, location} when is_list(args) -> {m, f, length(args), location}
        entry -> entry
      end)

    Logger.error([
      "Doqx #{role} #{inspect(module)} #{failure}\n",
      Exception.format_stacktrace(stacktrace)
    ])
  end

  def log_invalid(role, module),
    do: Logger.error("Doqx #{role} #{inspect(module)} returned an invalid value")
end
