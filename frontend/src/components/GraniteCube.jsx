import { useId } from 'react'

// The Granite Switch logo, drawn inline rather than loaded from public/granite-cubes.svg, so its
// two cubes can be told apart: the large one is the model, and the small one inside it is the
// adapter switched on. Ported from the Switch Adapters Hub's how-it-works page
// (switch-adapters-hub frontend/src/components/GraniteCube.jsx), the geometry the logo's own,
// face by face, in its drawing order.
//
// `on` names the adapter switched on, or is null for the base model alone, when the small cube
// fades to a trace. A new adapter plugs its cube in afresh: the inner group is keyed by it, so
// its entrance plays again. `busy` makes the part doing the work breathe while a call runs.

const SIDE = 'matrix(0.93672659,0.35006185,0,1,0,0)'
const MIRROR = 'matrix(-0.93672659,0.35006185,0,1,0,0)'
const FLAT = 'matrix(0.93688829,-0.34962886,0.93688829,0.34962886,0,0)'

export default function GraniteCube({ on = null, busy = false, label, className = '' }) {
  const gradient = `gs-cube-${useId().replace(/:/g, '')}`
  const classes = ['gs-cube', busy && 'gs-cube--busy', className].filter(Boolean).join(' ')
  const state = on ? 'adapter' : 'base'
  return (
    <svg
      className={classes}
      viewBox="0 0 750 750"
      data-on={state}
      role={label ? 'img' : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : 'true'}
      focusable="false"
    >
      <defs>
        <linearGradient
          id={gradient}
          x1="490.78799"
          y1="32.702923"
          x2="491.20642"
          y2="463.43018"
          gradientUnits="userSpaceOnUse"
          gradientTransform="matrix(0.99850638,0,0,0.98800358,0,9.1191318)"
        >
          <stop offset="0" stopColor="#006116" />
          <stop offset="1" stopColor="#00ab23" />
        </linearGradient>
      </defs>
      <g transform="translate(-396.72488,-43.888303)">
        <g className="gs-cube__outer">
          <rect
            fill={`url(#${gradient})`}
            width="344.86151"
            height="441.62872"
            x="478.99133"
            y="30.126156"
            transform={SIDE}
          />
          <rect
            fill="#00e464"
            width="344.802"
            height="344.802"
            x="-675.23218"
            y="1154.1407"
            transform={FLAT}
          />
          <rect
            fill="#6ee099"
            opacity="0.523651"
            width="344.86151"
            height="441.62872"
            x="-1168.7145"
            y="606.92505"
            transform={MIRROR}
          />
          <rect
            fill="#6ee099"
            width="344.802"
            height="344.802"
            x="-43.953358"
            y="522.862"
            transform={FLAT}
          />
        </g>
        <g key={on ?? 'base'} className="gs-cube__inner">
          <rect
            className="gs-cube__face gs-cube__face--side"
            width="234.42734"
            height="300.20703"
            x="654.20148"
            y="-15.097324"
            transform={SIDE}
          />
          <rect
            className="gs-cube__face gs-cube__face--floor"
            width="234.3869"
            height="234.3869"
            x="-408.35889"
            y="1062.4473"
            transform={FLAT}
          />
          <rect
            className="gs-cube__face gs-cube__face--far"
            width="234.42734"
            height="300.20703"
            x="-1123.0564"
            y="607.0528"
            transform={MIRROR}
          />
          <rect
            className="gs-cube__face gs-cube__face--lid"
            width="234.3869"
            height="234.3869"
            x="20.767092"
            y="633.32159"
            transform={FLAT}
          />
        </g>
      </g>
    </svg>
  )
}
