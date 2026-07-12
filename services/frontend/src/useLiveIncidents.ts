import { useEffect, useRef, useState } from 'react';
import type { Incident } from './api/types';
import { incidentsSocketUrl } from './api/client';

// Subscribes to the gateway's incident WebSocket and accumulates new incidents
// as they arrive, newest first. Reconnects on drop. Returns the live list.
export function useLiveIncidents(): Incident[] {
  const [live, setLive] = useState<Incident[]>([]);
  const wsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    let closed = false;
    let retry: ReturnType<typeof setTimeout>;

    const connect = () => {
      const ws = new WebSocket(incidentsSocketUrl());
      wsRef.current = ws;
      ws.onmessage = (ev) => {
        try {
          const incident = JSON.parse(ev.data) as Incident;
          setLive((prev) => [incident, ...prev].slice(0, 25));
        } catch {
          /* ignore malformed frames */
        }
      };
      ws.onclose = () => {
        if (!closed) retry = setTimeout(connect, 3000);
      };
    };
    connect();

    return () => {
      closed = true;
      clearTimeout(retry);
      wsRef.current?.close();
    };
  }, []);

  return live;
}
