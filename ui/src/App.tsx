import { useState } from "react";
import { Failure } from "./parts/Bits";
import { Header, type View } from "./parts/Header";
import { useShade } from "./useShade";
import { Audit } from "./views/Audit";
import { Cases } from "./views/Cases";
import { Fleet } from "./views/Fleet";
import { MachinePanel } from "./views/MachinePanel";
import { SignIn } from "./views/SignIn";

export default function App() {
  const shade = useShade();
  const [view, setView] = useState<View>("fleet");
  const [caseId, setCaseId] = useState<string | null>(null);
  const [machineId, setMachineId] = useState<string | null>(null);
  const machine = shade.machines.find((m) => m.machine_id === machineId);

  if (shade.locked) return <SignIn rejected={shade.rejected} onSubmit={shade.signIn} />;

  async function fork(id: string) {
    const started = await shade.fork(id);
    if (!started) return;
    setMachineId(null);
    setCaseId(started);
    setView("cases");
  }

  // Night is the quarantine. Everything else is on paper.
  return (
    <div className={`min-h-dvh ${view === "cases" ? "surface-night" : "surface-paper"}`}>
      <Header shade={shade} view={view} onView={setView} />
      {shade.error && !machine && <Failure text={shade.error} onDismiss={shade.dismissError} />}
      <main className="mx-auto max-w-[110rem] px-5 pt-10 pb-20 sm:px-10">
        {view === "fleet" && <Fleet shade={shade} onOpen={setMachineId} onFork={fork} />}
        {view === "cases" && (
          <Cases shade={shade} selected={caseId} onSelect={setCaseId} onOpen={setMachineId} />
        )}
        {view === "audit" && <Audit shade={shade} onOpen={setMachineId} />}
      </main>
      {machine && (
        <MachinePanel
          key={machine.machine_id}
          machine={machine}
          shade={shade}
          onFork={fork}
          onClose={() => setMachineId(null)}
        />
      )}
    </div>
  );
}
