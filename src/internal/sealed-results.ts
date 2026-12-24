// The checks of a finished job: 1 the signed summary, 2 one answer for every
// index, 3 each answer's signature, 4 each answer opens under the result key.
// They take the header, the encapsulation, the epoch and its result-signing key
// from the job file, and nothing from what is being checked.
import { Buffer } from "node:buffer";
import { SealedCheckError, SealedFormatError } from "./sealed-errors.js";
import {
  answerInfo, answerMessage, checkHex, computeBatchId, decodeBase64, FINAL_SUMMARY, isPoolBatch, keptRuns,
  parseHeader, readOneSpelling, sha256, suiteInfo, summaryMessage,
  type AnswerPlace, type Header, type Json, type ReturnedAnswer,
} from "./sealed-formats.js";
import { isRecord } from "./records.js";
import { epochSigned, signingKey, type Binding } from "./sealed-reply.js";
import type { Open } from "./sealed-recipient.js";

/** One batch as the client holds it. */
export interface BatchView extends Binding {
  signingPublic: Buffer;
  header: Buffer;
  enc: Buffer;
  parsed: Header;
  count: number;
  resultSuite: string;
}

export function batchView(held: { header: Buffer; enc: Buffer; epoch: string; signingPublic: Buffer }): BatchView {
  const { header, enc, epoch, signingPublic } = held;
  const parsed = parseHeader(header);
  checkHex(epoch, "epoch", 32);
  signingKey(signingPublic);
  return {
    batchId: computeBatchId(header, enc), headerHash: sha256(header).toString("hex"),
    header, enc, epoch, signingPublic, parsed, count: parsed.count, resultSuite: parsed.resultSuite,
  };
}

/** What a job used, as its signed summary counts it. */
export interface SealedBatchUsage {
  promptTokens: number;
  completionTokens: number;
  costMicrodollars: number;
  isByok: boolean;
}

/** The final summary of a job, whose signature and form have been checked. Times are Unix seconds. */
export interface SealedBatchSummary {
  status: "completed" | "expired" | "cancelled" | "failed";
  count: number;
  completed: number;
  failed: number;
  createdAt: number;
  finalizedAt: number;
  endedAt: number;
  usage: SealedBatchUsage;
}

const integer = (value: Json, name: string): number => Number(value[name]);

function summaryStatus(value: unknown): SealedBatchSummary["status"] {
  switch (value) {
    case "completed": case "expired": case "cancelled": case "failed": return value;
    default: throw new SealedCheckError(1, "summary_spelling");
  }
}

/** Check 1. For a Pool job, `kept` names the run whose answer counts for every index. */
export function checkSummary(raw: Buffer, view: BatchView): { summary: SealedBatchSummary; runs: string[] } {
  let value: Json;
  try {
    value = readOneSpelling(raw, FINAL_SUMMARY);
  } catch (error) {
    throw new SealedCheckError(1, "summary_spelling", error instanceof SealedFormatError ? error.reason : "");
  }
  if (value.batch_id !== view.batchId) throw new SealedCheckError(1, "summary_batch_id");
  if (value.header_hash !== view.headerHash) throw new SealedCheckError(1, "summary_header_hash");
  if (value.epoch !== view.epoch) throw new SealedCheckError(1, "summary_epoch");
  if (value.count !== view.count) throw new SealedCheckError(1, "summary_count");
  if (!epochSigned(view, summaryMessage(view.batchId, raw), decodeBase64(value.sig, "sig"))) {
    throw new SealedCheckError(1, "summary_signature");
  }
  let runs: string[];
  try {
    runs = view.parsed.pool === null ? Array.from({ length: view.count }, () => "") : keptRuns(value.kept, view.count);
  } catch (error) {
    throw new SealedCheckError(1, "summary_kept", error instanceof SealedFormatError ? error.detail : "");
  }
  const usage = isRecord(value.usage) ? value.usage : {};
  return {
    summary: {
      status: summaryStatus(value.status), count: view.count,
      completed: integer(value, "completed"), failed: integer(value, "failed"),
      createdAt: integer(value, "created_at"), finalizedAt: integer(value, "finalized_at"),
      endedAt: integer(value, "ended_at"),
      usage: {
        promptTokens: integer(usage, "prompt_tokens"), completionTokens: integer(usage, "completion_tokens"),
        costMicrodollars: integer(usage, "cost_microdollars"), isByok: usage.is_byok === true,
      },
    },
    runs,
  };
}

const placeOf = (view: BatchView, { index, run }: ReturnedAnswer): AnswerPlace =>
  ({ batchId: view.batchId, headerHash: view.headerHash, index, count: view.count, run });

// Check 3 of one answer: its run, then its encapsulation's length, then its signature.
function checkSigned(answer: ReturnedAnswer, view: BatchView, runFits: boolean): void {
  const { index, enc, ciphertext, sig } = answer;
  if (!runFits) throw new SealedCheckError(3, "answer_run", "", index);
  if (enc.length !== suiteInfo(view.resultSuite).enc) throw new SealedCheckError(3, "answer_enc_length", "", index);
  if (!epochSigned(view, answerMessage(placeOf(view, answer), enc, ciphertext), sig)) {
    throw new SealedCheckError(3, "answer_signature", "", index);
  }
}

/** Checks 1 to 3 over the whole set. Nothing is opened. The answers come back in index order. */
export function checkAnswers(summary: Buffer, answers: readonly ReturnedAnswer[], view: BatchView) {
  const checked = checkSummary(summary, view);
  const sorted = [...answers].sort((a, b) => a.index - b.index);
  if (sorted.length !== view.count || sorted.some(({ index }, place) => index !== place)) {
    throw new SealedCheckError(2, "answer_set", "not exactly one answer for every index");
  }
  for (const answer of answers) checkSigned(answer, view, answer.run === checked.runs[answer.index]);
  return { summary: checked.summary, answers: sorted };
}

/** Check 4. */
export async function openAnswer(answer: ReturnedAnswer, view: BatchView, open: Open): Promise<Buffer> {
  try {
    return await open(answer.enc, answerInfo(placeOf(view, answer)), answer.ciphertext);
  } catch (error) {
    if (!(error instanceof SealedFormatError)) throw error;
    throw new SealedCheckError(4, "answer_open", "", answer.index);
  }
}

/**
 * One answer on its own, as evidence that the batch was accepted. Without a
 * summary a Pool job's own run is the one that its signature must bind.
 */
export function checkSingleAnswer(answer: ReturnedAnswer, view: BatchView): void {
  if (answer.index >= view.count) throw new SealedCheckError(2, "answer_index", "", answer.index);
  checkSigned(answer, view, (answer.run !== "") === isPoolBatch(view.batchId));
}
