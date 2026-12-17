export const teacherInviteDays = 7;
export const teacherInviteSpacingSeconds = 10;

function cancellationReasons(error: unknown) {
  return error instanceof Error && error.name === "TransactionCanceledException"
    ? (error as Error & { CancellationReasons?: { Code?: string }[] }).CancellationReasons : undefined;
}

export const failedConditionAt = (error: unknown, index: number) =>
  cancellationReasons(error)?.[index]?.Code === "ConditionalCheckFailed";
export const inviteWriteConflict = (error: unknown) =>
  cancellationReasons(error)?.some(({ Code }) => Code === "TransactionConflict") === true;
