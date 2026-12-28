defmodule Doqx.Example.Zone do
  @moduledoc false
  @behaviour Doqx.Handler
  alias Doqx.{Message, Record}

  @impl true
  def handle_query(query, _context, _state) do
    [question] = query.questions
    name = String.downcase(question.name)
    soa = record("test.", :soa, {"ns.test.", "admin.test.", 1, 60, 60, 60, 60})

    opts =
      case {name, question.type, question.class} do
        {"example.test.", :a, :in} ->
          [answers: [record(question.name, :a, {192, 0, 2, 1})]]

        {"example.test.", :aaaa, :in} ->
          [answers: [record(question.name, :aaaa, {0x2001, 0xDB8, 0, 0, 0, 0, 0, 1})]]

        {"example.test.", :txt, :in} ->
          [answers: [record(question.name, :txt, List.duplicate(String.duplicate("x", 200), 8))]]

        {"example.test.", _, :in} ->
          [authority: [soa]]

        {_, _, :in} ->
          [rcode: :nxdomain, authority: [soa]]

        _ ->
          [rcode: :refused]
      end

    {:ok, Message.reply(query, Keyword.put(opts, :aa, true))}
  end

  defp record(name, type, data), do: %Record{name: name, type: type, data: data, ttl: 60}
end
