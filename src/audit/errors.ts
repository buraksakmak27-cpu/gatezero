/** The existing audit log is corrupted or cannot be trusted (fail-closed on startup). */
export class AuditChainError extends Error {
  override readonly name = "AuditChainError";
}

/** An audit entry could not be built or durably written. The gateway must deny. */
export class AuditWriteError extends Error {
  override readonly name = "AuditWriteError";
}
