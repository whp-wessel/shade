import { useState } from "react";
import { Button } from "../parts/Bits";

export function SignIn({ rejected, onSubmit }: { rejected: boolean; onSubmit: (key: string) => void }) {
  const [key, setKey] = useState("");
  return (
    <main className="surface-paper min-h-dvh p-6 sm:p-12">
      <h1 className="-ml-1 text-8xl leading-[0.85] font-bold tracking-[-0.05em] sm:text-[10.5rem]">shade</h1>
      <p className="mt-8 text-2xl leading-snug font-medium tracking-tight sm:text-3xl">
        Know what a machine is doing,
        <br />
        without looking inside.
      </p>
      <form
        className="mt-14 max-w-md"
        onSubmit={(e) => {
          e.preventDefault();
          if (key.trim()) onSubmit(key.trim());
        }}
      >
        <label className="block">
          Operator key, the controller’s <code>SHADE_API_KEY</code>
          <input
            type="password"
            autoComplete="current-password"
            autoFocus
            value={key}
            onChange={(e) => setKey(e.target.value)}
            aria-describedby={rejected ? "key-rejected" : undefined}
            aria-invalid={rejected || undefined}
            className="num mt-2 block w-full border-b-[1.5px] border-current bg-transparent py-2 text-lg"
          />
        </label>
        {rejected && (
          <p id="key-rejected" role="alert" className="mt-3 font-medium">
            The controller did not accept that key.
          </p>
        )}
        <Button type="submit" className="mt-6">
          Sign in
        </Button>
      </form>
    </main>
  );
}
