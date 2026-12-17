const plainText = (value: string) => value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g, "");

export function mailDisplay(subject: string | undefined, text: string | undefined) {
  const subjectChars = Array.from(plainText(subject ?? "").replace(/\s+/g, " ").trim());
  const bodyChars = Array.from(plainText(text ?? "").replace(/\r\n?/g, "\n").trim());
  return {
    subject: subjectChars.slice(0, 200).join("") + (subjectChars.length > 200 ? "..." : ""),
    body: bodyChars.slice(0, 8000).join(""),
    ...(bodyChars.length > 8000 ? { bodyTruncated: true } : {}),
  };
}
