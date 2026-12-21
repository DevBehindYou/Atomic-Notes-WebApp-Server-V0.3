const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const KINDS = new Set(['welcome', 'retention', 'milestone', 'compensation', 'promotion']);
const CLAIM_BODY = /^[ \t\r\n]*\{[ \t\r\n]*"reward_id"[ \t\r\n]*:[ \t\r\n]*"([^"]{36})"[ \t\r\n]*\}[ \t\r\n]*$/;
const REDEEM_BODY = /^[ \t\r\n]*\{[ \t\r\n]*"code"[ \t\r\n]*:[ \t\r\n]*"[0-9a-f]{32}"[ \t\r\n]*\}[ \t\r\n]*$/;

export function validRedemption(bytes: Uint8Array): boolean {
  // Require the literal single field and canonical code. Sign the original bytes.
  return bytes.byteLength <= 256 && REDEEM_BODY.test(new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes));
}

export function claimRewardId(bytes: Uint8Array): string | undefined {
  // Match the complete single-field JSON object. JSON.parse alone silently
  // accepts duplicate reward_id keys. The original bytes are signed unchanged.
  const text = new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes);
  const id = CLAIM_BODY.exec(text)?.[1];
  return id !== undefined && UUID_V4.test(id) ? id : undefined;
}

function validCoins(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 100;
}

function utcTime(value: unknown): value is string {
  if (typeof value !== 'string'
      || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)$/.test(value)) return false;
  const date = new Date(value);
  return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 19) === value.slice(0, 19);
}

// Rebuild both browser responses from public fields only. A malformed entry
// invalidates the whole list, so the browser never sees a partial result.
export function rewardList(data: Record<string, unknown>, token: string) {
  if (!Array.isArray(data.rewards)) return;
  const rewards = [];
  for (const item of data.rewards) {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) return;
    const { id, kind, title, coins, ends_at } = item as Record<string, unknown>;
    if (typeof id !== 'string' || !UUID_V4.test(id)
        || typeof kind !== 'string' || !KINDS.has(kind)
        || typeof title !== 'string' || !/^.{1,80}$/su.test(title) || title.includes(token)
        || !validCoins(coins) || !utcTime(ends_at)) return;
    rewards.push({ id, kind, title, coins, ends_at });
  }
  return { rewards };
}

export function rewardReceipt(data: Record<string, unknown>, requestedId?: string) {
  const { reward_id, coins, receipt_id, claimed_at } = data;
  if (typeof reward_id !== 'string' || !UUID_V4.test(reward_id)
      || (requestedId !== undefined && reward_id.toLowerCase() !== requestedId.toLowerCase())
      || !validCoins(coins) || typeof receipt_id !== 'string' || !UUID_V4.test(receipt_id)
      || !utcTime(claimed_at)) return;
  // Fractional seconds are the only public field that could echo a numeric code.
  if (requestedId === undefined && /\d{32}/.test(claimed_at)) return;
  return { reward_id, coins, receipt_id, claimed_at };
}
