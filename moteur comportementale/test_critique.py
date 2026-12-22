"""Évaluation sévère : attribution stricte, témoin au hasard, comptes déjà compromis pendant l'apprentissage,
champs inutiles ajoutés, regroupement en incidents.
Usage : python3 test_critique.py SEED [bruit]   puis   python3 test_critique.py agreger"""
import numpy as np, sys, os, pickle, glob, time
from collections import defaultdict, Counter
from datetime import datetime, timedelta
from parseur import Parseur
import moteur
from test_profils_machines import monde, APP, TOT

def preparer(seed):
    cache = f"cache_{seed}.pkl"
    if os.path.exists(cache): return pickle.load(open(cache, "rb"))
    ev, truth, plan, kinds, length = monde(seed); rng = np.random.default_rng(seed + 99)
    libres = [u for u in truth if u not in plan and u % 15]; choix = rng.choice(libres, 14, replace=False)
    longues = {int(u): int(rng.integers(APP + 2, TOT - 8)) for u in choix[:8]}
    compro = {int(u): [int(x) for x in rng.choice([m for m in range(60) if m % 6 != truth[int(u)]["dept"]], 5, replace=False)] for u in choix[8:]}
    for u, ms in compro.items():              # compromis dès le 3e jour : l'apprentissage voit déjà l'attaque
        for d in range(3, TOT):
            for m in ms:
                for _ in range(2): ev.append((d * 86400 + int(rng.integers(2, 5)) * 3600 + int(rng.integers(3600)), f"U{u}", f"C{m}", "Kerberos", 1))
    mediane = {u: float(rng.uniform(300, 3600)) for u in truth}; base = datetime(2026, 3, 1); lignes = []
    stamp = lambda t: (base + timedelta(seconds=int(t))).strftime("%b %e %H:%M:%S")
    for pid, (t, u, m, typ, ok) in enumerate(sorted(ev), 1000):
        n = int(u[1:]); d = t // 86400; ip = f"10.0.{n // 200}.{n % 200 + 1}"; k, d0 = plan.get(n, (None, 10**9))
        if k == kinds[0] and 0 <= d - d0 < 3 and typ == "NTLM": ip = "10.9.9.9"
        auth = "password" if typ == "NTLM" else "publickey"; tete = f"{m.lower()} sshd[{pid}]:"
        if not ok: lignes.append((t, f"{stamp(t)} {tete} Failed {auth} for {u.lower()} from {ip} port 5000 ssh2")); continue
        dur = mediane[n] * rng.lognormal(0, .5)
        if n in longues and 0 <= d - longues[n] < 5 and rng.random() < .3: dur *= 25
        lignes.append((t, f"{stamp(t)} {tete} Accepted {auth} for {u.lower()} from {ip} port 5000 ssh2"))
        if t + dur < TOT * 86400: lignes.append((t + dur, f"{stamp(t + dur)} {tete} pam_unix(sshd:session): session closed for user {u.lower()}"))
    open(f"auth_{seed}.log", "w").write("\n".join(l for _, l in sorted(lignes)) + "\n")
    evs = Parseur(annee=2026).fichier(f"auth_{seed}.log")
    r = (evs, ev, truth, plan, kinds, length, longues, compro); pickle.dump(r, open(cache, "wb")); return r

def etiquettes(ev, truth, plan, kinds, length, longues, compro):
    jourm = defaultdict(set); cnt = Counter()
    for t, u, m, *_ in ev:
        d = t // 86400; jourm[("user", u.lower(), d)].add(m.lower()); jourm[("host", m.lower(), d)].add(u.lower()); cnt[(u.lower(), m.lower(), d)] += 1
    tag = {}
    for u, (k, d0) in plan.items():
        hab = {f"c{m}" for m in truth[u]["machines"]}
        for d in range(d0, min(d0 + length[k], TOT)):
            ms = jourm.get(("user", f"u{u}", d), set()); tag[("user", f"u{u}", d)] = (u, k)
            for m in ({max(ms, key=lambda m: cnt[(f"u{u}", m, d)])} if ms and k == kinds[2] else ms - hab): tag[("host", m, d)] = (u, k)
    for u, d0 in longues.items():
        for d in range(d0, min(d0 + 7, TOT)): tag[("user", f"u{u}", d)] = (u, "sessions longues")
    for u in compro:
        for d in range(APP + 5, TOT): tag[("user", f"u{u}", d)] = (u, "déjà compromis à l'apprentissage")
    return tag, jourm

def evaluer(seed, bruit=False):
    evs, ev, truth, plan, kinds, length, longues, compro = preparer(seed)
    if bruit:
        r = np.random.default_rng(3)
        for e in evs:
            for j in range(8): e[f"champ_inutile_{j}"] = str(int(r.integers(0, 5)))
    t = time.time(); out = {}
    P0 = moteur.analyser(evs, APP, pairs=False); P1 = moteur.analyser(evs, APP, pairs=True)
    print(f"graine {seed}{' (bruit)' if bruit else ''} : moteur lancé deux fois en {time.time() - t:.0f}s", flush=True)
    tag, jourm = etiquettes(ev, truth, plan, kinds, length, longues, compro)
    vu = defaultdict(set)
    for (k, n, d), v in jourm.items():
        if d < APP: vu[(k, n)] |= v
    S = lambda P, f: {(s["type"], s["entite"], s["jour"]): f(s) for s in P[1]}
    qq = lambda P, k: max(np.quantile([s[k] for s in P[1]], .99), 1e-9)
    methodes = {"hybride, prior population": S(P0, lambda s: s["priorite"]), "hybride, prior pairs": S(P1, lambda s: s["priorite"]),
                "score seul (pairs)": S(P1, lambda s: s["score"]), "nouveauté seule (pairs)": S(P1, lambda s: s["nouveaute"]),
                "règle : liens jamais vus": {k: len(v - vu.get(k[:2], set())) for k, v in jourm.items() if k[2] >= APP}}
    h = np.random.default_rng(5); methodes["hasard"] = {k: h.random() for k in methodes["hybride, prior pairs"]}
    noms = kinds + ["sessions longues", "déjà compromis à l'apprentissage"]
    victimes = {nm: [u for u, (k, _) in plan.items() if k == nm] for nm in kinds}
    victimes["sessions longues"] = list(longues); victimes["déjà compromis à l'apprentissage"] = list(compro)
    res, tau_h = {}, None
    for nom, sc in methodes.items():
        r = np.random.default_rng(1); sc = {k: v + r.random() * 1e-9 for k, v in sc.items()}
        libres = sorted(v for k, v in sc.items() if k not in tag); tau = libres[-2 * (TOT - APP)]
        touches = {tag[k] for k, v in sc.items() if k in tag and v > tau}
        res[nom] = [np.mean([(u, k) in touches for u in victimes[k]]) for k in noms]
        if nom == "hybride, prior pairs": tau_h = tau
    al = [s for s in P1[1] if s["priorite"] > tau_h]; inc = moteur.incidents(al, P1[3])
    faux_al = sum((s["type"], s["entite"], s["jour"]) not in tag for s in al)
    faux_inc = 0
    for i in inc:
        cles = [("user", i["user"], i["jour"])] * bool(i["user"]) + [("host", m, i["jour"]) for m in i["machines"]]
        faux_inc += not any(c in tag for c in cles)
    dout = [f"{k}:{n}" for k, n in [("user", f"u{u}") for u in compro]]
    sig = lambda cle: cle in P1[2]["profils douteux"]
    flag = {"comptes déjà compromis signalés": np.mean([sig(f"user:u{u}") for u in compro]),
            "autres utilisateurs signalés à tort": np.mean([sig(f"user:u{u}") for u in truth if u not in compro]),
            "machines signalées": np.mean([sig(c) for c in P1[2]["profils douteux"] if c.startswith("host:")]) if False else sum(c.startswith("host:") for c in P1[2]["profils douteux"])}
    r = dict(res=res, noms=noms, faux_al=faux_al / (TOT - APP), faux_inc=faux_inc / (TOT - APP), n_inc=len(inc) / (TOT - APP), flag=flag, champs=P1[2])
    pickle.dump(r, open(f"res_{seed}{'_bruit' if bruit else ''}.pkl", "wb")); return r

def agreger(suffixe=""):
    fich = sorted(f for f in glob.glob("res_*.pkl") if f.endswith("_bruit.pkl") == bool(suffixe))
    R = [pickle.load(open(f, "rb")) for f in fich]
    print(f"\n=== {len(R)} tirage(s){' avec 8 champs inutiles' if suffixe else ''} : détection par type d'incident, 2 fausses alertes/jour ===")
    noms = R[0]["noms"]; print(f"{'':44s}" + "".join(f"{n[:11]:>13s}" for n in noms))
    for m in R[0]["res"]: print(f"{m:44s}" + "".join(f"{np.mean([r['res'][m][i] for r in R]):13.0%}" for i in range(len(noms))))
    print(f"alertes brutes/jour au seuil retenu : fausses={np.mean([r['faux_al'] for r in R]):.1f} | incidents regroupés/jour={np.mean([r['n_inc'] for r in R]):.1f}, dont faux={np.mean([r['faux_inc'] for r in R]):.1f}")
    for k in R[0]["flag"]: print(f"{k} : {np.mean([r['flag'][k] for r in R]):.2f}")

if __name__ == "__main__":
    if sys.argv[1] == "agreger": agreger(); agreger("b") if glob.glob("res_*_bruit.pkl") else None
    else: evaluer(int(sys.argv[1]), "bruit" in sys.argv)
