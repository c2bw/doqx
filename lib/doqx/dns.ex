defmodule Doqx.DNS do
  @moduledoc false

  alias Doqx.{Message, Question, Record}
  alias Doqx.DNS.{Codec, Codes, Name, Padding, Recovery}

  def encode_query(%Message{} = message, limit) do
    with :ok <- unsigned(message), :ok <- query_profile(message) do
      Padding.query(message, limit)
    end
  end

  def encode_query(_, _), do: {:error, :invalid_query}

  def decode(<<0::16, _::binary>> = packet) do
    case Codec.decode(packet) do
      {:ok, _} = success ->
        success

      {:error, reason} ->
        case Recovery.scan(packet) do
          {:error, fatal}
          when fatal in [:edns_keepalive, :unexpected_response, :signed_message] ->
            {:error, if(fatal == :unexpected_response, do: reason, else: fatal)}

          _ ->
            {:error, reason}
        end
    end
  end

  def decode(<<_::16, _::binary>>), do: {:error, :nonzero_id}
  def decode(_), do: {:error, :invalid_header}

  def decode_request(<<0::16, _::binary>> = packet) do
    case Codec.decode(packet) do
      {:ok, _} = success ->
        success

      {:error, reason} ->
        case Recovery.scan(packet) do
          {:ok, header} when reason not in [:signed_message, :edns_keepalive] ->
            rcode = if reason == :unsupported_rdata, do: :refused, else: :formerr
            {:reject, header, rcode}

          {:error, evidence} when evidence != :unrecoverable_syntax ->
            {:error, evidence}

          _ ->
            {:error, reason}
        end
    end
  end

  def decode_request(packet), do: decode(packet)

  def query_profile(%Message{qr: true}), do: {:error, :unexpected_response}
  def query_profile(%Message{id: id}) when id != 0, do: {:error, :nonzero_id}

  def query_profile(%Message{opcode: opcode}) when opcode not in [:query, 0],
    do: {:error, :unsupported_opcode}

  def query_profile(%Message{questions: [%Question{type: type}]})
      when type in [:ixfr, :axfr, 251, 252],
      do: {:error, :transfer}

  def query_profile(%Message{edns: %{version: version}}) when version != 0,
    do: {:error, :edns_version}

  def query_profile(%Message{
        qr: false,
        tc: false,
        aa: false,
        ra: false,
        rcode: rcode,
        questions: [%Question{class: class, type: type}],
        answers: [],
        authority: []
      })
      when rcode in [:noerror, 0] do
    if Codes.class(class) in 1..65_534 and Codes.class(class) != 254 and
         Codes.type(type) in 1..65_534 and Codes.type(type) not in [41, 249, 250, 253, 254],
       do: :ok,
       else: {:error, :invalid_question}
  end

  def query_profile(_), do: {:error, :invalid_query}

  def response_profile(%Message{qr: true, id: 0, opcode: opcode} = response, request) do
    with true <- Codes.opcode(opcode) == Codes.opcode(request.opcode),
         true <- match_question?(response, request) do
      :ok
    else
      _ -> {:error, :response_mismatch}
    end
  catch
    {:dns, reason} -> {:error, reason}
  end

  def response_profile(_, _), do: {:error, :response_mismatch}

  def encode_response(%Message{} = message, request, limit) do
    with :ok <- unsigned(message), :ok <- response_profile(message, request) do
      Padding.response(message, request, limit)
    end
  end

  def encode_response(_, _, _), do: {:error, :invalid_response}

  defp match_question?(%{questions: [%Question{} = a]}, %{questions: [%Question{} = b]}) do
    Codes.type(a.type) == Codes.type(b.type) and Codes.class(a.class) == Codes.class(b.class) and
      Name.equal?(a.name, b.name)
  end

  defp match_question?(%{questions: [], rcode: rcode, answers: []}, _request) do
    Codes.rcode(rcode) in 1..4095
  end

  defp match_question?(_, _), do: false

  defp unsigned(message) do
    if Enum.any?([message.answers, message.authority, message.additional], &signed?/1),
      do: {:error, :signed_message},
      else: :ok
  end

  defp signed?([%Record{type: type} | _]) when type in [24, 250, :tsig], do: true
  defp signed?([_ | tail]), do: signed?(tail)
  defp signed?(_), do: false
end
