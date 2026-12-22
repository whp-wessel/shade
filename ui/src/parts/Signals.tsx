import { featureLabel, featureValue, signalKey } from "../domain";
import type { FeatureAttribution } from "../types";

/** The strongest signals behind a score, each next to its normal value. */
export function Signals({ items }: { items: FeatureAttribution[] }) {
  if (items.length === 0) return <p className="dim">No signals recorded.</p>;
  return (
    <table className="w-full text-left">
      <thead className="dim text-sm">
        <tr>
          <th className="pb-2 font-normal">Signal</th>
          <th className="pb-2 pl-4 text-right font-normal">Here</th>
          <th className="pb-2 pl-4 text-right font-normal">Baseline</th>
          <th className="pb-2 pl-4 text-right font-normal">z-score</th>
        </tr>
      </thead>
      <tbody>
        {items.slice(0, 3).map((a) => (
          <tr key={signalKey(a)} className="rule-t align-baseline">
            <td className="py-2.5" title={a.feature}>
              {featureLabel(a.feature)}
              <span className="dim block text-sm">{a.head} model</span>
            </td>
            <td className="num py-2.5 pl-4 text-right">{featureValue(a.feature, a.value)}</td>
            <td className="num dim py-2.5 pl-4 text-right">{featureValue(a.feature, a.baseline_mean)}</td>
            <td className="num py-2.5 pl-4 text-right">
              {a.z_score > 0 ? "+" : ""}
              {a.z_score.toFixed(1)}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
