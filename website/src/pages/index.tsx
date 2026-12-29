import {useEffect} from 'react';
import type {ReactNode} from 'react';
import Link from '@docusaurus/Link';
import useBaseUrl from '@docusaurus/useBaseUrl';
import useDocusaurusContext from '@docusaurus/useDocusaurusContext';
import Layout from '@theme/Layout';

type ShotProps = {name: string; alt: string; light?: boolean; priority?: boolean};

// A real console capture (synthetic data) in a quiet window frame. Each shot
// ships in a dark and a light theme; the page theme picks.
function Shot({name, alt, light, priority}: ShotProps): ReactNode {
  const dark = useBaseUrl(`/${name}-dark.jpg`);
  const bright = useBaseUrl(`/${name}-${light ? 'light' : 'dark'}.jpg`);
  const load = priority ? ('eager' as const) : ('lazy' as const);
  return (
    <figure className="kv-shot">
      <div className="kv-shot__bar" aria-hidden="true">
        <i /><i /><i />
      </div>
      <img className="kv-shot__img kv-shot__img--dark" src={dark} alt={alt}
        width={1440} height={760} loading={load} decoding="async" />
      <img className="kv-shot__img kv-shot__img--light" src={bright} alt={alt}
        width={1440} height={760} loading={load} decoding="async" />
    </figure>
  );
}

type ChapterProps = {
  eyebrow: string;
  title: string;
  body: string;
  shot: ShotProps;
  tone?: 'light' | 'dark';
};

function Chapter({eyebrow, title, body, shot, tone = 'light'}: ChapterProps): ReactNode {
  return (
    <section className={`kv-chapter kv-chapter--${tone}`}>
      <div className="kv-chapter__copy kv-reveal">
        <p className="kv-eyebrow">{eyebrow}</p>
        <h2 className="kv-h2">{title}</h2>
        <p className="kv-lede">{body}</p>
      </div>
      <div className="kv-chapter__shot kv-reveal">
        <Shot {...shot} />
      </div>
    </section>
  );
}

const STATS: {n: string; label: string}[] = [
  {n: '1,567', label: 'detection rules in 20 packs'},
  {n: '437', label: 'read-only tools for AI agents over MCP'},
  {n: '0', label: 'actions on a host until its operator turns them on'},
];

const PRINCIPLES: {title: string; body: string}[] = [
  {title: 'Observation first', body: 'Findings, ledgers and exports. Killing a process, isolating a host or refusing a risky AI agent tool call happens only where the host\'s operator has turned it on.'},
  {title: 'Offline by design', body: 'You send audit logs, SBOMs and messages. Kavach reads them offline. It never calls a cloud API, scans a host or fetches a link.'},
  {title: 'Their own sign-in', body: 'Give each person a login and a role. Viewers are read-only on every endpoint, and every change names who made it.'},
  {title: 'Evidence or silence', body: 'The investigation step keeps a claim only if it cites a finding or event. A model can phrase it. It cannot invent it.'},
];

export default function Home(): ReactNode {
  const {siteConfig} = useDocusaurusContext();

  useEffect(() => {
    const els = Array.from(document.querySelectorAll<HTMLElement>('.kv-reveal'));
    if (!('IntersectionObserver' in window) ||
        window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      return;
    }
    document.documentElement.classList.add('kv-js');
    const io = new IntersectionObserver((entries) => {
      for (const e of entries) {
        if (e.isIntersecting) {
          e.target.classList.add('kv-in');
          io.unobserve(e.target);
        }
      }
    }, {rootMargin: '0px 0px -12% 0px', threshold: 0.08});
    els.forEach((el) => io.observe(el));
    return () => {
      io.disconnect();
      document.documentElement.classList.remove('kv-js');
    };
  }, []);

  return (
    <Layout
      title={`${siteConfig.title}. See every threat. Touch nothing.`}
      description="Kavach. Observation-first endpoint, cloud and AI security. Detect and report. You decide what may act.">
      <main className="kv">
        <section className="kv-hero" aria-label="Kavach">
          <p className="kv-hero__brand">Kavach</p>
          <h1 className="kv-hero__title">
            See every threat.<br />Touch nothing.
          </h1>
          <p className="kv-hero__lede">
            Observation-first security for endpoints, cloud and AI agents.
            Kavach detects and reports. Acting on a host (kill, isolate, refusing a risky AI agent
            tool call) is opt-in and off by default.
          </p>
          <div className="kv-cta">
            <Link className="kv-btn kv-btn--primary" to="/docs/intro">Get started</Link>
            <Link className="kv-btn kv-btn--link" to="/docs/screenshots">See the console</Link>
          </div>
          <div className="kv-hero__shot">
            <Shot name="overview" alt="The Kavach overview: findings, fleet, detections per hour and severity" light priority />
          </div>
          <p className="kv-fine">Every screenshot on this page is a real console filled with synthetic data.</p>
        </section>

        <section className="kv-stats" aria-label="At a glance">
          <div className="kv-stats__row">
            {STATS.map((s) => (
              <div key={s.label} className="kv-stat kv-reveal">
                <div className="kv-stat__n">{s.n}</div>
                <div className="kv-stat__label">{s.label}</div>
              </div>
            ))}
          </div>
        </section>

        <Chapter
          eyebrow="Risk"
          title="The state of the fleet, at a glance."
          body="A dial for the fleet risk index, hosts by band, and the riskiest hosts first. Open any of them to see why."
          shot={{name: 'risk', alt: 'Risk page: fleet risk dial, hosts by band and the riskiest hosts', light: true}}
        />
        <Chapter
          tone="dark"
          eyebrow="Coverage"
          title="Know what you can see."
          body="Every ATT&CK technique is a tile: dashed where no rule exists, red where something was observed. Gaps are obvious."
          shot={{name: 'attack-matrix', alt: 'ATT&CK matrix heatmap showing rule coverage and observed techniques', light: true}}
        />
        <Chapter
          eyebrow="Timeline"
          title="Seven days, one lane per host."
          body="Bars are activity, dots are findings. Spot the host that went quiet, or loud, without opening a query."
          shot={{name: 'host-timeline', alt: 'Host timeline: one lane per host over seven days', light: true}}
        />
        <Chapter
          tone="dark"
          eyebrow="Attack chains"
          title="How it unfolded."
          body="Related findings are grouped into a chain and laid out by tactic. The arrows show link strength, and the page says why they were grouped."
          shot={{name: 'attack-chain', alt: 'An attack chain laid out by tactic with link strength between findings', light: true}}
        />
        <Chapter
          eyebrow="Process tree"
          title="Where it came from. What it started."
          body="Open a finding and see the process behind it, its parents and its children, from start to exit."
          shot={{name: 'process-tree', alt: 'Finding drawer with the process tree of a flagged process', light: true}}
        />

        <section className="kv-agents">
          <div className="kv-agents__inner kv-reveal">
            <p className="kv-eyebrow">For agents</p>
            <h2 className="kv-h2">Let your AI read. Never let it act.</h2>
            <p className="kv-lede">
              The MCP server gives an agent 437 read-only tools over stdio, or
              over HTTP with a bearer token. Writes are off unless you turn
              them on, and each one names the agent that made it. Kavach also
              watches the agents on your endpoints: coding assistants, MCP
              servers and local model servers.
            </p>
            <div className="kv-cta kv-cta--center">
              <Link className="kv-btn kv-btn--link" to="/docs/mcp-integration">MCP integration</Link>
              <Link className="kv-btn kv-btn--link" to="/docs/ai-investigate">Evidence-bound investigation</Link>
            </div>
          </div>
        </section>

        <section className="kv-principles" aria-label="Principles">
          <h2 className="kv-h2 kv-reveal">Built to be trusted.</h2>
          <div className="kv-grid">
            {PRINCIPLES.map((p) => (
              <article key={p.title} className="kv-card kv-reveal">
                <h3>{p.title}</h3>
                <p>{p.body}</p>
              </article>
            ))}
          </div>
        </section>

        <section className="kv-final">
          <h2 className="kv-h2 kv-reveal">Start here.</h2>
          <p className="kv-lede kv-reveal">Install it, send it some events, and read what it found.</p>
          <div className="kv-cta kv-cta--center kv-reveal">
            <Link className="kv-btn kv-btn--primary" to="/docs/intro">Open the docs</Link>
            <Link className="kv-btn kv-btn--link" href="https://github.com/zyvorai/zyvor-kavach">GitHub</Link>
          </div>
        </section>
      </main>
    </Layout>
  );
}
