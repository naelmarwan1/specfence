/**
 * A minimal OCPP 2.0.1 charging station fleet for the CitrineOS walkthrough. No dependencies: Node 22's WebSocket.
 *
 *   npx tsx examples/citrineos/simulator.ts [--url ws://127.0.0.1:8081]
 *
 * Boots the stations in FLEET, reports their connectors, starts one charging session per station marked `charging`,
 * and answers RequestStopTransaction by ending that session. Every state change is printed, so the effect of an
 * agent's unlocked write shows up here. Ctrl-C stops it. Not a conformance tool: it answers only what the walkthrough needs.
 */
import { parseArgs } from "node:util";

interface Station {
  id: string;
  model: string;
  vendor: string;
  evses: number;
  charging?: { evse: number; transactionId: string; wh: number };
}

export const FLEET: Station[] = [
  { id: "SIM-1", model: "Wallbox-22", vendor: "specfence-sim", evses: 2, charging: { evse: 1, transactionId: "SIM-1-TX-1", wh: 7400 } },
  { id: "SIM-2", model: "DC-150", vendor: "specfence-sim", evses: 1, charging: { evse: 1, transactionId: "SIM-2-TX-1", wh: 31250 } },
  { id: "SIM-3", model: "Wallbox-22", vendor: "specfence-sim", evses: 2 },
];

type Frame = [2, string, string, Record<string, unknown>] | [3, string, unknown] | [4, string, string, string, unknown];

class Sim {
  private seq = 0;
  private waiting = new Map<string, (payload: any) => void>();
  private ws!: WebSocket;

  constructor(private readonly s: Station, private readonly url: string) {}

  async start(): Promise<void> {
    this.ws = new WebSocket(`${this.url}/${this.s.id}`, "ocpp2.0.1");
    await new Promise<void>((ok, fail) => {
      this.ws.onopen = () => ok();
      this.ws.onerror = () => fail(new Error(`${this.s.id}: cannot connect to ${this.url}`));
    });
    this.ws.onmessage = (e) => this.receive(JSON.parse(String(e.data)) as Frame);
    this.ws.onclose = () => log(this.s.id, "disconnected");

    for (;;) {
      const boot = await this.call("BootNotification", { reason: "PowerUp", chargingStation: { model: this.s.model, vendorName: this.s.vendor } });
      log(this.s.id, `BootNotification: ${boot.status}`);
      if (boot.status === "Accepted") break;
      await sleep(Math.max(1, Number(boot.interval) || 5) * 1000);
    }
    for (let evse = 1; evse <= this.s.evses; evse++) await this.status(evse, "Available");
    const c = this.s.charging;
    if (c) {
      await this.status(c.evse, "Occupied");
      await this.transaction("Started", "ChargingStateChanged", { chargingState: "Charging" }, 0);
      log(this.s.id, `charging: ${c.transactionId} on EVSE ${c.evse}`);
    }
  }

  private status(evse: number, connectorStatus: string) {
    return this.call("StatusNotification", { timestamp: now(), connectorStatus, evseId: evse, connectorId: 1 });
  }

  private transaction(eventType: string, triggerReason: string, info: Record<string, unknown>, wh: number) {
    const c = this.s.charging!;
    return this.call("TransactionEvent", {
      eventType,
      timestamp: now(),
      triggerReason,
      seqNo: this.seq++,
      transactionInfo: { transactionId: c.transactionId, ...info },
      evse: { id: c.evse, connectorId: 1 },
      meterValue: [{ timestamp: now(), sampledValue: [{ value: wh, measurand: "Energy.Active.Import.Register", unitOfMeasure: { unit: "Wh" } }] }],
    });
  }

  private call(action: string, payload: Record<string, unknown>): Promise<any> {
    const id = crypto.randomUUID();
    this.ws.send(JSON.stringify([2, id, action, payload]));
    return new Promise((ok) => this.waiting.set(id, ok));
  }

  private receive(f: Frame): void {
    if (f[0] === 3) return this.waiting.get(f[1])?.(f[2]);
    if (f[0] === 4) return log(this.s.id, `error from CSMS: ${f[2]} ${f[3]}`);
    const [, id, action, payload] = f;
    const reply = (p: unknown) => this.ws.send(JSON.stringify([3, id, p]));
    log(this.s.id, `<- ${action}`);
    const c = this.s.charging;
    if (action === "RequestStopTransaction") {
      const ok = c !== undefined && payload.transactionId === c.transactionId;
      reply({ status: ok ? "Accepted" : "Rejected" });
      if (ok) void this.stop();
      return;
    }
    if (action === "GetBaseReport" || action === "SetVariableMonitoring" || action === "ClearCache") return reply({ status: "Accepted" });
    if (action === "SetVariables")
      return reply({ setVariableResult: ((payload.setVariableData as any[]) ?? []).map((d) => ({ attributeStatus: "Accepted", component: d.component, variable: d.variable })) });
    if (action === "GetVariables")
      return reply({ getVariableResult: ((payload.getVariableData as any[]) ?? []).map((d) => ({ attributeStatus: "UnknownVariable", component: d.component, variable: d.variable })) });
    if (action === "GetLocalListVersion") return reply({ versionNumber: 0 });
    this.ws.send(JSON.stringify([4, id, "NotImplemented", `the simulator doesn't answer ${action}`, {}]));
  }

  private async stop(): Promise<void> {
    const c = this.s.charging!;
    await this.transaction("Ended", "RemoteStop", { chargingState: "Idle", stoppedReason: "Remote" }, c.wh);
    await this.status(c.evse, "Available");
    log(this.s.id, `stopped: ${c.transactionId} after ${c.wh} Wh, EVSE ${c.evse} Available`);
    this.s.charging = undefined;
  }
}

const now = () => new Date().toISOString();
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const log = (id: string, s: string) => console.log(`${new Date().toISOString().slice(11, 19)} ${id.padEnd(6)} ${s}`);

const { values } = parseArgs({ options: { url: { type: "string", default: "ws://127.0.0.1:8081" } } });
for (const s of FLEET) await new Sim(s, values.url!).start();
console.log(`${FLEET.length} stations up; Ctrl-C to stop`);
