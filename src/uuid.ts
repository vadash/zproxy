export const UUID_BODY =
  "[0-9a-f]{8}-[0-9a-f]{4}-[1-7][0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}";

export const UUID_RE = new RegExp(`^${UUID_BODY}$`, "i");

export function isUuid(v: string | null | undefined): v is string {
  return !!v && UUID_RE.test(v);
}
