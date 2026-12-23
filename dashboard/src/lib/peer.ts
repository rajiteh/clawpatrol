// peerLabel returns a short display label for an enrolled peer identity.
export function peerLabel(p: {
  display_name?: string;
  subject_key?: string;
  session_id: string;
}): string {
  return p.display_name || p.subject_key || p.session_id;
}
