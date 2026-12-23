import { useCallback, useEffect, useRef, useState } from "react";

export interface AsyncState<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  /** HTTP status of a failed request, when the failure had one. */
  errorStatus: number | null;
  reload: () => void;
  /**
   * Load again without the loading state: what is shown stays while the
   * request runs, and stays if it fails (the error is still reported).
   */
  refresh: () => void;
}

export function useAsync<T>(
  loader: () => Promise<T>,
  deps: unknown[] = [],
): AsyncState<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [errorStatus, setErrorStatus] = useState<number | null>(null);
  const generation = useRef(0);

  const load = useCallback((quiet: boolean) => {
    const current = ++generation.current;
    if (!quiet) {
      setLoading(true);
      setError(null);
      setErrorStatus(null);
    }
    loader()
      .then((result) => {
        if (generation.current === current) {
          setData(result);
          setError(null);
          setErrorStatus(null);
          setLoading(false);
        }
      })
      .catch((err: unknown) => {
        if (generation.current === current) {
          setError(err instanceof Error ? err.message : String(err));
          const status = (err as { status?: unknown } | null)?.status;
          setErrorStatus(typeof status === "number" ? status : null);
          setLoading(false);
        }
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  const run = useCallback(() => load(false), [load]);
  const refresh = useCallback(() => load(true), [load]);

  useEffect(() => {
    run();
  }, [run]);

  return { data, loading, error, errorStatus, reload: run, refresh };
}
