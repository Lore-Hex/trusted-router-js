/**
 * Errors of the sealed batch client.
 *
 * Every error carries `reason`, a short stable word for the rule or the answer
 * that stopped the call, and a message in plain words. Neither ever holds a
 * result key's seed, a shared secret, a request or an opened answer. One error
 * holds private text of another kind: SealedRequestRejectedError carries the
 * rule and the message that the gateway sealed to this client about a request
 * that is not valid, and they can quote from that request (its `custom_id`,
 * for one).
 *
 * These errors are a family of their own, under SealedBatchError. They are not
 * TrustedRouterError. A sealed call can also throw what is not about the batch:
 * a TypeError for arguments that do not go together, the `Private inference
 * requires an image-pinned gatewayPolicy` error for a model that needs a
 * verified connection, and the file system's own error for a file that cannot
 * be written.
 *
 * This module has no imports from Node, so the package root can export it.
 */

/** What a read found of the batch that a job made with `replaces` replaces. */
export interface ReplacedBatch {
  batchId: string;
  /** Its job file, as `replaces` named it. */
  jobFile: string;
  /** Something that its epoch signed was found, so that batch was accepted. */
  accepted: boolean;
  /** Its job file is still there. It alone opens that batch's answers. */
  jobFileFound: boolean;
  /** What was found. */
  evidence: "receipt" | "summary" | "answer" | null;
}

/** Base of the errors about a sealed batch, its key and its files. */
export class SealedBatchError extends Error {
  /** A short stable word for the rule or the answer that stopped the call. */
  readonly reason: string;
  /** For a job made with `replaces`, what the call found of the batch that it replaces. */
  replaced: ReplacedBatch | null = null;

  constructor(message: string, reason: string) {
    super(message);
    this.name = "SealedBatchError";
    this.reason = reason;
  }
}

/** Bytes that are not in their form, or a value that a format cannot hold. */
export class SealedFormatError extends SealedBatchError {
  readonly detail: string;
  /** The position of the request or answer concerned, when there is one. */
  readonly index: number | null;

  constructor(reason: string, detail = "", index: number | null = null) {
    super(detail ? `${reason}: ${detail}` : reason, reason);
    this.name = "SealedFormatError";
    this.detail = detail;
    this.index = index;
  }
}

/**
 * One of the checks of a finished job refused what came back. `check` is its
 * number: 1 the signed summary, 2 one answer for every index, 3 each answer's
 * signature, 4 each answer opens under the result key.
 */
export class SealedCheckError extends SealedFormatError {
  readonly check: 1 | 2 | 3 | 4;

  constructor(check: 1 | 2 | 3 | 4, reason: string, detail = "", index: number | null = null) {
    super(reason, detail, index);
    this.name = "SealedCheckError";
    this.check = check;
  }
}

/**
 * This library or this runtime cannot do what a suite needs: today the X-Wing
 * suite, which needs ML-KEM-768.
 */
export class SealedCryptoUnavailableError extends SealedBatchError {
  constructor(message: string, reason: string) {
    super(message, reason);
    this.name = "SealedCryptoUnavailableError";
  }
}

/**
 * The sealing key could not be got or checked, so nothing was sealed or sent.
 * `step` is the step of the check that refused: 1 the answer that carries the
 * key, 2 the attestation token, 3 the token's binding to the key document,
 * 4 the signed custody list, 5 the image on that list, 6 the time left to seal
 * and a suite this client has.
 */
export class SealingKeyError extends SealedBatchError {
  readonly step: 1 | 2 | 3 | 4 | 5 | 6;

  constructor(message: string, reason: string, step: 1 | 2 | 3 | 4 | 5 | 6) {
    super(message, reason);
    this.name = "SealingKeyError";
    this.step = step;
  }
}

/**
 * A job file that is not in its form, or that does not hold together (a seed
 * that does not give its public key, among others).
 */
export class SealedJobFileError extends SealedBatchError {
  readonly path: string | null;

  constructor(message: string, reason: string, path: string | null = null) {
    super(message, reason);
    this.name = "SealedJobFileError";
    this.path = path;
  }
}

/**
 * What is known after a create that did not end accepted:
 *
 *   "uncertain"  The batch may exist and may be running.
 *   "refused"    An instance that holds the key refused the body, under its
 *                signature. The batch may exist all the same.
 *   "rejected"   The gateway found a request not valid, under its signature.
 *   "unchecked"  The gateway said that a request was not valid, but its answer
 *                could not be checked.
 *   "not_taken"  The gateway does not take sealed batches from this account, as
 *                it said to the first attempt of a new create.
 *   "gone"       A 410 answer; see `reason`.
 *   "stopped"    Any other answer after which the SDK does not send again, or
 *                something here that keeps it from sending. The message says
 *                whether the same bytes can go later, once that is put right.
 */
export type SealedCreateOutcome =
  | "uncertain"
  | "refused"
  | "rejected"
  | "unchecked"
  | "not_taken"
  | "gone"
  | "stopped";

/**
 * A sealed create that did not end accepted. `jobFile` stays where it is. `param`
 * is what the gateway's answer was about, when it named the `model`, the `pool` or
 * one of its terms (`pool.on_deadline`, say).
 */
export class SealedCreateError extends SealedBatchError {
  readonly outcome: SealedCreateOutcome;
  readonly jobFile: string | null;
  readonly statusCode: number | null;
  readonly param: string | null;

  constructor(message: string, reason: string, outcome: SealedCreateOutcome,
              jobFile: string | null, statusCode: number | null = null, param: string | null = null) {
    super(message, reason);
    this.name = "SealedCreateError";
    this.outcome = outcome;
    this.jobFile = jobFile;
    this.statusCode = statusCode;
    this.param = param;
  }
}

/** The outcome of the create is not known: the batch may exist. */
export class SealedCreateUncertainError extends SealedCreateError {
  constructor(message: string, reason: string, jobFile: string | null,
              statusCode: number | null = null, param: string | null = null) {
    super(message, reason, "uncertain", jobFile, statusCode, param);
    this.name = "SealedCreateUncertainError";
  }
}

/**
 * A signed refusal verified, and a read by the batch id found nothing that the
 * epoch signed. The batch may exist all the same.
 */
export class SealedCreateRefusedError extends SealedCreateError {
  readonly refusalReason: string;

  constructor(message: string, refusalReason: string, jobFile: string | null, statusCode: number) {
    super(message, "sealing_key_expired", "refused", jobFile, statusCode);
    this.name = "SealedCreateRefusedError";
    this.refusalReason = refusalReason;
  }
}

/**
 * The gateway found a request not valid, and said which under the epoch's
 * signature, sealed to the result key. `rule` and `detailMessage` are for
 * people to read. Nothing should be decided by them.
 */
export class SealedRequestRejectedError extends SealedCreateError {
  /** The request's position, from 0. */
  readonly index: number;
  readonly rule: string;
  readonly detailMessage: string;

  constructor(message: string, detail: { index: number; rule: string; message: string },
              jobFile: string | null) {
    super(message, "sealed_request_rejected", "rejected", jobFile, 400);
    this.name = "SealedRequestRejectedError";
    this.index = detail.index;
    this.rule = detail.rule;
    this.detailMessage = detail.message;
  }
}

/**
 * The gateway does not take sealed batches from this account: it answered the
 * `seal` block in the first attempt of a new create as it answers an unknown
 * field. After an attempt that had no answer, and for a stored body, the same
 * answer settles nothing: that is a SealedCreateUncertainError.
 */
export class SealedBatchesNotTakenError extends SealedCreateError {
  constructor(message: string, reason: string, jobFile: string | null,
              statusCode: number | null = null) {
    super(message, reason, "not_taken", jobFile, statusCode);
    this.name = "SealedBatchesNotTakenError";
  }
}

/** What a read that gave no batch or no results ended with. */
export type SealedReadOutcome =
  | "deleted"
  | "expired"
  | "key_lost"
  | "not_found"
  | "not_finished"
  | "format_old"
  | "unavailable"
  | "timeout"
  | "stopped";

/**
 * A sealed batch could not be read, or it has not finished.
 *
 * HTTP 410 with `batch_expired` means that the time for reading is over: it ends
 * 28 days after `endedAt`, or 25 for a Pool order. The status `expired` says how a
 * job ended. It does not by itself end the time for reading.
 *
 * For HTTP 410 with `sealing_key_lost`, keep the local files private and contact
 * support with the batch id to request a refund.
 */
export class SealedBatchReadError extends SealedBatchError {
  readonly outcome: SealedReadOutcome;
  readonly statusCode: number | null;
  /**
   * True on a read's 404 when the job file holds the epoch's signed receipt:
   * the batch was accepted, and storage may have removed it since.
   */
  readonly proofOfAcceptance: boolean;

  constructor(message: string, reason: string, outcome: SealedReadOutcome,
              statusCode: number | null = null, proofOfAcceptance = false) {
    super(message, reason);
    this.name = "SealedBatchReadError";
    this.outcome = outcome;
    this.statusCode = statusCode;
    this.proofOfAcceptance = proofOfAcceptance;
  }
}
