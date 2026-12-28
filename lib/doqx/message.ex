defmodule Doqx.Message do
  @moduledoc "A DNS message with derived section counts and independent EDNS metadata."

  defstruct id: 0,
            qr: false,
            opcode: :query,
            rcode: :noerror,
            aa: false,
            tc: false,
            rd: false,
            ra: false,
            ad: false,
            cd: false,
            questions: [],
            answers: [],
            authority: [],
            additional: [],
            edns: nil

  @type rcode ::
          :noerror | :formerr | :servfail | :nxdomain | :notimp | :refused | :badvers | 0..4095
  @type edns :: %{
          udp_size: 0..65_535,
          version: 0..255,
          do: boolean(),
          options: [{0..65_535, binary()}]
        }
  @type t :: %__MODULE__{
          id: 0..65_535,
          qr: boolean(),
          opcode: :query | 0..15,
          rcode: rcode(),
          aa: boolean(),
          tc: boolean(),
          rd: boolean(),
          ra: boolean(),
          ad: boolean(),
          cd: boolean(),
          questions: [Doqx.Question.t()],
          answers: [Doqx.Record.t()],
          authority: [Doqx.Record.t()],
          additional: [Doqx.Record.t()],
          edns: edns() | nil
        }

  @doc """
  Builds a zero-ID response carrying the request's question, opcode, RD and CD.
  Choose answer flags and records explicitly.

      iex> Doqx.Message.reply(%Doqx.Message{rd: true}, rcode: :refused).rcode
      :refused
  """
  @spec reply(t(), keyword()) :: t()
  def reply(%__MODULE__{} = query, opts \\ []) do
    opts =
      Keyword.validate!(opts, [
        :rcode,
        :aa,
        :tc,
        :ra,
        :ad,
        :answers,
        :authority,
        :additional,
        :edns
      ])

    struct!(
      %__MODULE__{
        qr: true,
        opcode: query.opcode,
        rd: query.rd,
        cd: query.cd,
        questions: query.questions
      },
      opts
    )
  end
end
