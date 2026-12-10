import type { IncomingMessage } from 'node:http';
import type { Socket } from 'node:net';
import type { FastifyInstance } from 'fastify';
import { WebSocket, WebSocketServer } from 'ws';
import type { RiskStatus } from '@watchtower/shared';
import { parseCookieValue, SESSION_COOKIE_NAME, verifyAdminSessionJwt } from '../auth/session.js';
import type { AlertRow } from '../db/index.js';
import type { RiskReason } from '../db/types.js';
import type { GraphEdge, GraphNode } from '../graph/service.js';

export type RealtimeMessage =
  | {
      type: 'graph_update';
      project_id: string;
      nodes: GraphNode[];
      edges: GraphEdge[];
    }
  | {
      type: 'risk_update';
      project_id: string;
      user: string;
      score: number;
      status: RiskStatus;
      reasons: RiskReason[];
    }
  | {
      type: 'alert_created';
      project_id: string;
      alert: AlertRow;
    }
  | {
      type: 'alert_updated';
      project_id: string;
      alert: AlertRow;
    };

export class RealtimeHub {
  private readonly wss: WebSocketServer;
  private readonly clientsByProject = new Map<string, Set<WebSocket>>();

  public constructor(private readonly jwtSecret: string) {
    this.wss = new WebSocketServer({ noServer: true });
  }

  public attachToFastify(app: FastifyInstance): void {
    const upgradeHandler = (req: IncomingMessage, socket: Socket, head: Buffer) => {
      void this.handleUpgrade(req, socket, head);
    };
    app.server.on('upgrade', upgradeHandler);
    app.addHook('onClose', async () => {
      app.server.off('upgrade', upgradeHandler);
      await this.close();
    });
  }

  private async handleUpgrade(req: IncomingMessage, socket: Socket, head: Buffer): Promise<void> {
    const rawUrl = req.url ?? '/';
    const parsedUrl = new URL(rawUrl, 'http://localhost');
    if (parsedUrl.pathname !== '/ws') {
      socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
      socket.destroy();
      return;
    }

    const token = parseCookieValue(req.headers.cookie, SESSION_COOKIE_NAME);
    if (!token) {
      socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      socket.destroy();
      return;
    }

    const claims = await verifyAdminSessionJwt(token, this.jwtSecret);
    if (!claims) {
      socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      socket.destroy();
      return;
    }

    const requestedProject = parsedUrl.searchParams.get('project_id') ?? claims.project_ids[0];
    if (!requestedProject || !claims.project_ids.includes(requestedProject)) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      socket.destroy();
      return;
    }

    this.wss.handleUpgrade(req, socket, head, (ws) => {
      this.registerClient(requestedProject, ws);
      this.wss.emit('connection', ws, req);
    });
  }

  public registerClient(projectId: string, ws: WebSocket): void {
    let set = this.clientsByProject.get(projectId);
    if (!set) {
      set = new Set<WebSocket>();
      this.clientsByProject.set(projectId, set);
    }
    set.add(ws);

    ws.on('close', () => {
      const group = this.clientsByProject.get(projectId);
      if (!group) return;
      group.delete(ws);
      if (group.size === 0) {
        this.clientsByProject.delete(projectId);
      }
    });
  }

  public broadcast(projectId: string, message: RealtimeMessage): number {
    const group = this.clientsByProject.get(projectId);
    if (!group || group.size === 0) return 0;

    const payload = JSON.stringify(message);
    let sent = 0;
    for (const client of group) {
      if (client.readyState === WebSocket.OPEN) {
        client.send(payload);
        sent += 1;
      }
    }
    return sent;
  }

  public getConnectedCount(projectId: string): number {
    return this.clientsByProject.get(projectId)?.size ?? 0;
  }

  public async close(): Promise<void> {
    for (const group of this.clientsByProject.values()) {
      for (const ws of group) {
        ws.terminate();
      }
    }
    this.clientsByProject.clear();
    await new Promise<void>((resolve) => {
      this.wss.close(() => {
        resolve();
      });
    });
  }
}
