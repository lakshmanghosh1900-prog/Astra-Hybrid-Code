export function Approver({ value, onChange }: { value: string; onChange: (value: string) => void }) {
  return <label className="flex items-center gap-3 text-xs text-zinc-400">
    Independent approver
    <input className="min-w-0 flex-1 border-b border-zinc-700 bg-transparent p-1 text-zinc-100"
      placeholder="ID if required by policy" maxLength={256} value={value}
      onChange={(event) => onChange(event.target.value)} />
  </label>;
}
