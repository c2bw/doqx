defmodule Doqx.Server.Admission do
  @moduledoc false
  use GenServer

  def start_link(max), do: GenServer.start_link(__MODULE__, max)
  def claim(server, worker), do: GenServer.call(server, {:claim, worker})

  @impl true
  def init(max), do: {:ok, {max, MapSet.new()}}

  @impl true
  def handle_call({:claim, worker}, _from, {max, active} = state) do
    if MapSet.size(active) < max do
      {:reply, :ok, {max, MapSet.put(active, Process.monitor(worker))}}
    else
      {:reply, :full, state}
    end
  end

  @impl true
  def handle_info({:DOWN, ref, :process, _, _}, {max, active}),
    do: {:noreply, {max, MapSet.delete(active, ref)}}

  def handle_info(_message, state), do: {:noreply, state}
end
