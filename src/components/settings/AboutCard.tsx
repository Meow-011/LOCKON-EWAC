/** What this is, which build of it, and on what. */
import { APP_VERSION } from '../../lib/constants';
import { useEngineStore } from '../../stores/engineStore';

export function AboutCard() {
  // What the running sidecar is, so a stale build cannot hide behind a version
  // string that never changes.
  const engineBuild = useEngineStore(s => s.engineBuild);
  return (
    <div className="glass-card mb-6 p-8 flex flex-col md:flex-row items-center md:items-start gap-10 bg-gradient-to-r from-space-900/80 to-space-900/20 border-l-4 border-l-neon-500">
      <div className="flex-shrink-0 flex flex-col items-center group mt-2">
        <img src="/brand/LOCKON_logo.svg" alt="Lockon Mascot" className="w-32 h-32 object-contain group-hover:scale-105 transition-transform duration-500" />
        <div className="mt-4 bg-space-900/80 px-3 py-1 rounded-sm text-[10px] font-mono text-neon-400 border border-neon-500/30 tracking-widest">v{APP_VERSION}</div>
      </div>

      <div className="flex-grow flex flex-col items-center md:items-start text-center md:text-left">
        <h2 className="text-3xl font-bold text-white text-tactical tracking-widest mb-1">LOCKON EWAC</h2>
        <div className="text-[11px] font-mono text-gray-400 mb-5 uppercase tracking-wider">Early Warning & Control - Network Audit</div>

        <div className="flex flex-wrap items-center justify-center md:justify-start gap-2 mb-6">
          <span className="px-2 py-1 bg-risk-critical/10 border border-risk-critical/30 rounded text-[9px] font-tactical text-risk-critical tracking-widest">CORE: RUST / TAURI</span>
          <span className="px-2 py-1 bg-neon-500/10 border border-neon-500/30 rounded text-[9px] font-tactical text-neon-400 tracking-widest">UI: VITE / REACT</span>
          {/*
            The engine badge says which build, not just which language.

            It read "ENGINE: PYTHON 3" while the engine reported a hardcoded
            "0.1.0", so a sidecar compiled days earlier looked identical to a
            fresh one — and a decoding bug already fixed in the source went
            on being reported from the field, because nothing anywhere said
            the running .exe predated the fix. A build older than the source
            is called out rather than merely displayed.
          */}
          {(() => {
            const build = engineBuild;
            if (!build) {
              return (
                <span
                  className="px-2 py-1 bg-space-700/40 border border-space-500/40 rounded text-[9px] font-tactical text-gray-400 tracking-widest"
                  title="The engine has not reported its build. Either it is not connected, or it predates the build stamp — in which case it is at least this old."
                >ENGINE: BUILD UNKNOWN</span>
              );
            }
            const stamp = build.built_at ? build.built_at.replace('T', ' ').replace('+00:00', 'Z') : 'unknown';
            const rev = build.git_describe ?? 'no revision';
            const dirty = build.git_describe?.includes('dirty');
            return (
              <span
                className={`px-2 py-1 rounded text-[9px] font-tactical tracking-widest ${
                  dirty
                    ? 'bg-amber-500/10 border border-amber-500/30 text-amber-300'
                    : 'bg-signal-strong/10 border border-signal-strong/30 text-signal-strong'
                }`}
                title={`Python ${build.python} · ${build.frozen ? 'compiled sidecar' : 'running from source'}`
                  + `\nBuilt: ${stamp}`
                  + `\nRevision: ${rev}`
                  + (dirty ? '\n\nBuilt from a working tree with uncommitted changes, so the revision does not identify it exactly.' : '')
                  + (build.frozen ? '\n\nIf this is older than your last change to engine/, rebuild the sidecar — the running code is not the code you edited.' : '')}
              >
                ENGINE: {build.frozen ? 'BUILD' : 'SOURCE'} {stamp.slice(0, 16)}
              </span>
            );
          })()}
          <span className="px-2 py-1 bg-risk-high/10 border border-risk-high/30 rounded text-[9px] font-tactical text-risk-high tracking-widest">GIS: MAPLIBRE-GL</span>
        </div>

        <div className="text-[11px] text-gray-400 font-mono leading-relaxed border-t border-space-500/20 pt-5 w-full space-y-3">
          {/*
            What an IT approver reads first on this screen. It described v1 --
            "agentic network warfare", "an autonomous offensive kill-chain ...
            PMKID capture, and offline Hashcat ... for red team operations" --
            for a version from which every one of those was removed, and said
            "operating strictly off-grid" while the online map fetches tiles.
          */}
          <p>
            <strong className="text-neon-400 font-tactical tracking-wide">LOCKON EWAC</strong> audits an organisation's own networks: Wi-Fi surveys across <strong>2.4, 5 and 6 GHz</strong>, LAN audits, and the reports that come out of them.
          </p>
          <p>
            It surveys, inspects and reports. It does not attack: no deauthentication, no traffic interception, no brute force, no handshake capture or cracking. Every estimated position carries its error radius, and every coverage figure says what it did not reach.
          </p>
          <p>
            Everything it records stays on this machine. It reaches the internet for the online map, whose providers see the area you view (with no connection an installed offline map stands in, and the online map comes back by itself), and for a CVE update, when you ask for one. SECURITY.md lists everything that leaves the machine.
          </p>
          <p className="text-risk-high text-[10px] mt-2 border-l-2 border-risk-high pl-2">
            Audit only networks you are authorised to assess.
          </p>
        </div>
      </div>
    </div>
  );
}
