import type { CopyState } from "../domain";

type V3 = [x: number, y: number, z: number];
type V2 = [x: number, y: number];

const YAW = 0.3;
const PITCH = 0.66;
const UNIT = 100;
const [sy, cy, sp, cp] = [Math.sin(YAW), Math.cos(YAW), Math.sin(PITCH), Math.cos(PITCH)];

/** Orthographic view from the front right, looking down. x goes right, y up, z toward the viewer. */
function project([x, y, z]: V3): V2 {
  return [(x * cy - z * sy) * UNIT, (x * sy * sp + z * cy * sp - y * cp) * UNIT];
}

const points = (ps: V2[]) => ps.map((p) => p.map((n) => n.toFixed(1)).join(",")).join(" ");
const face = (...ps: V3[]) => points(ps.map(project));

interface Box {
  x: number;
  y: number;
  z: number;
  w: number;
  h: number;
  d: number;
}
type Paint = { top: string; front: string; side: string };

function Solid({ box: { x, y, z, w, h, d }, paint }: { box: Box; paint: Paint }) {
  const [x1, y1, z1] = [x + w, y + h, z + d];
  return (
    <g strokeLinejoin="round" strokeWidth="1">
      <polygon points={face([x, y1, z], [x1, y1, z], [x1, y1, z1], [x, y1, z1])} fill={paint.top} stroke={paint.top} />
      <polygon points={face([x, y, z1], [x1, y, z1], [x1, y1, z1], [x, y1, z1])} fill={paint.front} stroke={paint.front} />
      <polygon points={face([x1, y, z], [x1, y, z1], [x1, y1, z1], [x1, y1, z])} fill={paint.side} stroke={paint.side} />
    </g>
  );
}

function hull(ps: V2[]): V2[] {
  const sorted = [...ps].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const turn = (o: V2, a: V2, b: V2) => (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0]);
  const half = (list: V2[]) => {
    const out: V2[] = [];
    for (const p of list) {
      while (out.length > 1 && turn(out[out.length - 2], out[out.length - 1], p) <= 0) out.pop();
      out.push(p);
    }
    return out.slice(0, -1);
  };
  return [...half(sorted), ...half(sorted.reverse())];
}

/** The shadow a box throws on the surface it stands on. */
function shadow({ x, y, z, w, h, d }: Box): string {
  const [ox, oz] = [h * 0.75, h * -0.32];
  const base: [number, number][] = [
    [x, z],
    [x + w, z],
    [x + w, z + d],
    [x, z + d],
  ];
  return points(
    hull(base.flatMap(([a, b]) => [project([a, y, b]), project([a + ox, y, b + oz])])),
  );
}

/** Text lying on the front face of a box, set in hundredths of a unit from its top left corner. */
function onFront(box: Box): string {
  const [ox, oy] = project([box.x, box.y + box.h, box.z + box.d]);
  const [ax, ay] = project([1, 0, 0]);
  const [bx, by] = project([0, -1, 0]);
  return `matrix(${[ax, ay, bx, by].map((n) => (n / 100).toFixed(4)).join(" ")} ${ox.toFixed(1)} ${oy.toFixed(1)})`;
}

const PAINT = {
  slab: { top: "#d0cfc9", front: "#aaa9a3", side: "#98978f" },
  machine: { top: "#f4f1e9", front: "#e4e1d7", side: "#bdbab1" },
  copy: { top: "#1b1d21", front: "#0b0c0e", side: "#050607" },
  wall: { top: "#f0eee6", front: "#dddad0", side: "#b5b2a9" },
  gate: { top: "#3a3d41", front: "#24272a", side: "#17191b" },
  bar: { top: "#ff6a40", front: "#ff3d0a", side: "#c42c04" },
  packet: { top: "#ff6a40", front: "#ff3d0a", side: "#c42c04" },
} satisfies Record<string, Paint>;

const SLAB: Box = { x: -0.7, y: 0, z: -1.2, w: 3.1, h: 0.18, d: 4.5 };
const ORIGINAL: Box = { x: 0.2, y: 0.18, z: -0.6, w: 1.3, h: 2, d: 1.3 };
const PIT = { x0: 3.9, x1: 9.1, z0: -1.9, z1: 3.3, depth: 1.05 };
const COPY: Box = { x: 4.75, y: -PIT.depth, z: -0.9, w: 1.3, h: 2, d: 1.3 };
const DENY: Box = { x: 4.45, y: -PIT.depth, z: 1.65, w: 1.95, h: 0.62, d: 0.14 };
const HOLE = { x: 7.75, z: 0.75, r: 0.62 };
const TAP_X = ORIGINAL.x + ORIGINAL.w / 2;

const ROUTE: V2[] = (
  [
    [COPY.x + COPY.w / 2, -PIT.depth, 0.45],
    [COPY.x + COPY.w / 2 + 0.1, -PIT.depth, 1.2],
    [6.5, -PIT.depth, 1.3],
    [HOLE.x, -PIT.depth, HOLE.z],
  ] as V3[]
).map(project);
const PACKETS = 9;

const shift = ([x, y]: V2) => `translate(${x.toFixed(1)}px, ${y.toFixed(1)}px)`;

function along(k: number): V2 {
  const at = k * (ROUTE.length - 1);
  const i = Math.min(ROUTE.length - 2, Math.floor(at));
  const [a, b, t] = [ROUTE[i], ROUTE[i + 1], at - i];
  return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t];
}

const TRAVEL = `@keyframes to-sinkhole { ${ROUTE.map(
  (p, i) => `${((i / (ROUTE.length - 1)) * 100).toFixed(1)}% { transform: ${shift(p)}; }`,
).join(" ")} }`;

interface Props {
  copy: CopyState;
  traffic: boolean;
  contained: boolean;
  label: string;
}

/** The real machine on its host slab, and its copy in the quarantine pit. */
export function QuarantineScene({ copy, traffic, contained, label }: Props) {
  const { x0, x1, z0, z1, depth } = PIT;
  const [hx, hy] = project([HOLE.x, -depth, HOLE.z]);
  const slabTop = SLAB.y + SLAB.h;
  const footprint = face(
    [COPY.x, -depth, COPY.z],
    [COPY.x + COPY.w, -depth, COPY.z],
    [COPY.x + COPY.w, -depth, COPY.z + COPY.d],
    [COPY.x, -depth, COPY.z + COPY.d],
  );
  return (
    <svg viewBox="-200 -240 1160 640" role="img" aria-label={label} className="block w-full bg-[#a5a39c]">
      <style>{TRAVEL}</style>
      <defs>
        <clipPath id="pit-opening">
          <polygon points={face([x0, 0, z0], [x1, 0, z0], [x1, 0, z1], [x0, 0, z1])} />
        </clipPath>
      </defs>

      <Solid box={SLAB} paint={PAINT.slab} />
      <polygon
        points={face(
          [TAP_X - 0.11, slabTop, ORIGINAL.z + ORIGINAL.d],
          [TAP_X + 0.11, slabTop, ORIGINAL.z + ORIGINAL.d],
          [TAP_X + 0.11, slabTop, SLAB.z + SLAB.d],
          [TAP_X - 0.11, slabTop, SLAB.z + SLAB.d],
        )}
        fill="#4a4b4b"
      />
      <polygon points={shadow(ORIGINAL)} fill="#111214" opacity="0.3" />
      <Solid box={ORIGINAL} paint={PAINT.machine} />
      <text transform={onFront(ORIGINAL)} x="12" y="32" fontSize="25" fontWeight="600" fill="#111214">
        original
      </text>
      {contained && (
        <Solid
          box={{ x: TAP_X - 0.32, y: slabTop, z: 2.1, w: 0.64, h: 0.46, d: 0.14 }}
          paint={PAINT.bar}
        />
      )}

      <g clipPath="url(#pit-opening)">
        <polygon points={face([x0, -depth, z0], [x1, -depth, z0], [x1, -depth, z1], [x0, -depth, z1])} fill="#26292d" />
        <polygon points={face([x0, 0, z0], [x1, 0, z0], [x1, -depth, z0], [x0, -depth, z0])} fill="#34373c" />
        <polygon points={face([x0, 0, z0], [x0, 0, z1], [x0, -depth, z1], [x0, -depth, z0])} fill="#17191c" />
        <ellipse cx={hx} cy={hy} rx={HOLE.r * UNIT} ry={HOLE.r * UNIT * sp} fill="#010101" stroke="#3b3f44" strokeWidth="5" />
        {copy === "running" && <polygon points={shadow(COPY)} fill="#000" opacity="0.4" />}
      </g>
      {copy === "running" ? (
        <>
          <Solid box={COPY} paint={PAINT.copy} />
          <text transform={onFront(COPY)} x="12" y="32" fontSize="25" fontWeight="600" fill="#f0eee6">
            copy
          </text>
        </>
      ) : (
        <polygon
          points={footprint}
          fill="none"
          stroke="#f0eee6"
          strokeWidth="2"
          strokeDasharray="7 7"
          opacity={copy === "booting" ? 0.9 : 0.35}
        />
      )}
      {copy === "running" &&
        traffic &&
        Array.from({ length: PACKETS }, (_, i) => (
          <g
            key={i}
            style={{
              transform: shift(along((i + 0.5) / PACKETS)),
              animation: "to-sinkhole 3.6s linear infinite",
              animationDelay: `${(-3.6 * i) / PACKETS}s`,
            }}
          >
            <Solid box={{ x: -0.07, y: 0, z: -0.07, w: 0.14, h: 0.14, d: 0.14 }} paint={PAINT.packet} />
          </g>
        ))}
      <Solid box={DENY} paint={PAINT.wall} />
      <text
        transform={onFront(DENY)}
        x="14"
        y="39"
        fontSize="19"
        fill="#111214"
        style={{ fontFamily: "var(--font-mono)", letterSpacing: 0 }}
      >
        deny 0.0.0.0/0
      </text>
    </svg>
  );
}
