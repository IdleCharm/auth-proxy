export interface AuthStateEntry {
  readonly state: string;
  readonly codeVerifier: string;
  readonly nonce: string;
  readonly rd: string;
  readonly providerId: string;
  readonly requireMfa: boolean;
  readonly createdAt: number;
}

export interface AuthStateStoreOptions {
  readonly ttlMs?: number;
  readonly maxEntries?: number;
  readonly now?: () => number;
}

const DEFAULT_TTL_MS = 5 * 60 * 1000;
const DEFAULT_MAX_ENTRIES = 1000;

export class AuthStateStore {
  private readonly entries = new Map<string, AuthStateEntry>();
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly now: () => number;

  public constructor(options: AuthStateStoreOptions = {}) {
    this.ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    this.maxEntries = options.maxEntries ?? DEFAULT_MAX_ENTRIES;
    this.now = options.now ?? (() => Date.now());
  }

  public set(entry: Omit<AuthStateEntry, 'createdAt'>): AuthStateEntry {
    const now = this.now();
    this.pruneExpired(now);

    if (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey !== undefined) {
        this.entries.delete(oldestKey);
      }
    }

    const stored: AuthStateEntry = {
      ...entry,
      createdAt: now,
    };
    this.entries.set(stored.state, stored);
    return stored;
  }

  public consume(state: string): AuthStateEntry | null {
    const entry = this.entries.get(state);
    if (!entry) {
      return null;
    }

    // Single-use: always delete immediately upon lookup.
    this.entries.delete(state);

    if (this.now() - entry.createdAt > this.ttlMs) {
      return null;
    }

    return entry;
  }

  public get size(): number {
    this.pruneExpired(this.now());
    return this.entries.size;
  }

  private pruneExpired(now: number): void {
    for (const [key, entry] of this.entries.entries()) {
      if (now - entry.createdAt > this.ttlMs) {
        this.entries.delete(key);
      }
    }
  }
}
