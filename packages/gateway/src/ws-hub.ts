import type { Server } from 'node:http';
import { WebSocket, WebSocketServer } from 'ws';
import type { AetherClawGateway } from './dispatcher.js';
import type { WSMessage } from './types.js';

export class GatewayWsHub {
  private readonly wss: WebSocketServer;
  private readonly gateway: AetherClawGateway;
  private heartbeatTimer: NodeJS.Timeout | null = null;

  constructor(server: Server, gateway: AetherClawGateway, heartbeatIntervalMs = 1000) {
    this.gateway = gateway;
    this.wss = new WebSocketServer({ server, path: '/ws' });

    this.wss.on('connection', (socket) => {
      this.gateway.setConnectedClients(this.wss.clients.size);
      this.send(socket, { type: 'snapshot', payload: this.gateway.getSnapshot() });

      socket.on('close', () => {
        this.gateway.setConnectedClients(this.wss.clients.size);
      });

      socket.on('error', () => {
        this.gateway.setConnectedClients(this.wss.clients.size);
      });
    });

    this.gateway.on('incident', (incident) => {
      this.broadcast({ type: 'incident_update', payload: incident });
    });
    this.gateway.on('candidate', (candidate) => {
      this.broadcast({ type: 'candidate_update', payload: candidate });
    });
    this.gateway.on('lease', (lease) => {
      this.broadcast({ type: 'lease_update', payload: lease });
    });
    this.gateway.on('receipt', (receipt) => {
      this.broadcast({ type: 'receipt', payload: receipt });
    });
    this.gateway.on('alert', (alert) => {
      this.broadcast({ type: 'alert', payload: alert });
    });
    this.gateway.on('openclaw_session', (session) => {
      this.broadcast({ type: 'openclaw_session', payload: session });
    });

    this.heartbeatTimer = setInterval(() => {
      const hb = this.gateway.nextHeartbeat();
      this.broadcast({ type: 'heartbeat', payload: hb });
    }, heartbeatIntervalMs);
  }

  broadcast(message: WSMessage): void {
    const encoded = JSON.stringify(message);
    for (const client of this.wss.clients) {
      if (client.readyState === WebSocket.OPEN) {
        client.send(encoded);
      }
    }
  }

  close(): void {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    this.wss.close();
  }

  private send(socket: WebSocket, message: WSMessage): void {
    if (socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify(message));
    }
  }
}
