"""Profils personnels (utilisateur, machine) appris sur TOUS les champs fournis par le parseur.
Usage : python3 moteur.py journaux... [--jours 30] [--annee 2026] [--confirmes ok.csv]
Sorties : profils.json, alertes.csv, incidents.csv (alertes regroupées), champs.txt (champs appris / ignorés), rejets.log"""
import sys, csv, json, math
from collections import Counter, defaultdict
import numpy as np
from parseur import Parseur

HORS = {"ts", "format", "session_id", "pid", "port", "recordnumber", "processid", "threadid", "executionprocessid", "keywords", "opcodevalue"}
LIENS = {"user", "host", "src_ip", "src_host", "dst_ip", "process", "url", "cible"}

def nombre(v):
    try: x = float(v); return x if math.isfinite(x) else None
    except (TypeError, ValueError): return None

def decouvrir(evs):
    """Décide seul, sur la période d'apprentissage, comment traiter chaque champ."""
    vals = defaultdict(list)
    for e in evs:
        for k, v in e.items():
            if k not in HORS and isinstance(v, (str, int, float)): vals[k].append(v)
    cat, num, ignores = [], [], []
    for k, v in vals.items():
        distinct = len(set(map(str, v)))
        if all(nombre(x) is not None for x in v[:2000]) and (distinct > 20 or k in ("duration", "bytes")): num.append(k)
        elif k not in LIENS and len(v) > 50 and distinct > .5 * len(v): ignores.append(k)     # identifiants uniques
        else: cat.append(k)
    return sorted(cat), sorted(num), sorted(ignores)

def resumer(evs, cat, num):
    """Résumé d'une journée d'une entité."""
    c = {k: Counter(str(e[k]) for e in evs if k in e) for k in cat}
    c["heure"] = Counter()
    for e in evs:
        h = int(e["ts"] % 86400 // 3600)
        for d, w in ((-1, .25), (0, .5), (1, .25)): c["heure"][str((h + d) % 24)] += w
    n = {k: [math.log1p(max(nombre(e[k]), 0)) for e in evs if k in e and nombre(e[k]) is not None] for k in num}
    return {"c": c, "n": n, "vol": math.log1p(len(evs)), "echecs": math.log1p(sum(e.get("outcome") == 0 for e in evs))}

class Profil:
    def __init__(self): self.c, self.n, self.vol, self.ech = defaultdict(Counter), defaultdict(list), [], []
    def ajouter(self, j, signe=1):
        for k, v in j["c"].items():
            for x, w in v.items(): self.c[k][x] += signe * w
        if signe > 0:
            for k, v in j["n"].items(): self.n[k] = (self.n[k] + v)[-2000:]
            self.vol = (self.vol + [j["vol"]])[-60:]; self.ech = (self.ech + [j["echecs"]])[-60:]
    def mesurer(self, j, prior, champs):
        out = np.zeros(len(champs)); neuf = 0.0; detail = {}
        for i, k in enumerate(champs):
            if k == "volume": out[i] = abs(j["vol"] - np.median(self.vol)); detail[k] = f"{math.expm1(j['vol']):.0f} événements (habituel {math.expm1(np.median(self.vol)):.0f})"
            elif k == "échecs": out[i] = max(0, j["echecs"] - np.median(self.ech)); detail[k] = f"{math.expm1(j['echecs']):.0f} échecs"
            elif k in j["n"]:
                v, h = j["n"][k], self.n.get(k)
                if v and h:
                    med = np.median(h); ech = max(1.48 * np.median(np.abs(np.array(h) - med)), .3)
                    out[i] = max(abs(x - med) for x in v) / ech
                    pire = max(v, key=lambda x: abs(x - med)); detail[k] = f"{k}={math.expm1(pire):.0f} (habituel {math.expm1(med):.0f})"
            elif k in j["c"] and j["c"][k]:
                vu, tot, p0 = self.c.get(k, {}), sum(self.c.get(k, {}).values()), prior.get(k, {})
                q = lambda x: p0.get(x, 1e-4)
                jour = j["c"][k]; m = sum(jour.values())
                out[i] = sum(w * -math.log((vu.get(x, 0) + 2 * q(x)) / (tot + 2)) for x, w in jour.items()) / m
                nouveaux = [x for x in jour if vu.get(x, 0) <= 1e-9]
                if k in LIENS: neuf += sum(-math.log(q(x)) for x in nouveaux)
                if nouveaux and k != "heure": detail[k] = f"{k} nouveau : {', '.join(nouveaux[:3])}"
                else:
                    rare = min(jour, key=lambda x: vu.get(x, 0)); detail[k] = f"{k} inhabituel : {rare}{' h' if k == 'heure' else ''}"
        return out, neuf, detail

def pairs_prior(R, app, link, global_prior, k=10):
    """Vraisemblance a priori d'un lien = ce que font les entités au comportement voisin (cosinus), mêlé à la population."""
    noms = [n for n in R if len([d for d in R[n] if d in app]) >= 5]
    vocab = sorted({x for n in noms for d in R[n] if d in app for x in R[n][d]["c"].get(link, {})})
    if len(noms) < 15 or not vocab or len(noms) * len(vocab) > 4e7: return {}
    idx = {x: i for i, x in enumerate(vocab)}; M = np.zeros((len(noms), len(vocab)))
    for i, n in enumerate(noms):
        for d in R[n]:
            if d in app:
                for x, w in R[n][d]["c"].get(link, {}).items(): M[i, idx[x]] += w
    P = M / np.maximum(M.sum(1, keepdims=True), 1e-9); N = M / np.maximum(np.linalg.norm(M, axis=1, keepdims=True), 1e-9)
    S = N @ N.T; np.fill_diagonal(S, -1); out = {}
    for i, n in enumerate(noms):
        voisins = np.argsort(S[i])[-k:]; peer = P[voisins].mean(0)
        out[n] = {x: .7 * peer[j] + .3 * global_prior.get(x, 1e-4) for j, x in enumerate(vocab) if peer[j] > 0 or global_prior.get(x, 0) > 0}
    return out

def metriques(total, link):
    oc = total.c.get("outcome", {}); h = total.c["heure"]; sh = max(sum(h.values()), 1e-9); sl = max(sum(total.c.get(link, {}).values()), 1e-9)
    return np.array([oc.get("0", 0) / max(sum(oc.values()), 1e-9), sum(h[str(x)] for x in (22, 23, 0, 1, 2, 3, 4, 5)) / sh,
                     sum(v / sl > .03 for v in total.c.get(link, {}).values()), math.expm1(np.median(total.vol))])

def analyser(evs, jours_app=30, confirmes=frozenset(), pairs=False):   # pairs : prior de pairs, sans gain mesuré
    t0 = evs[0]["ts"] // 86400 * 86400
    jour = lambda e: int((e["ts"] - t0) // 86400)
    app_evs = [e for e in evs if jour(e) < jours_app]
    cat, num, ignores = decouvrir(app_evs)
    prior = {}
    for k in cat:
        c = Counter(str(e[k]) for e in app_evs if k in e); s = sum(c.values())
        prior[k] = {x: v / s for x, v in c.items()}
    profils, scores, douteux, liens_jour = {}, [], {}, defaultdict(set)
    for e in evs:
        if e.get("user") and e.get("host"): liens_jour[("user", e["user"], jour(e))].add(e["host"]); liens_jour[("host", e["host"], jour(e))].add(e["user"])
    for type_ in ("user", "host"):
        ent = defaultdict(lambda: defaultdict(list))
        for e in evs:
            if e.get(type_): ent[e[type_]][jour(e)].append(e)
        cat_e = [k for k in cat if k != type_]
        champs = ["heure", "volume", "échecs"] + cat_e + num
        R = {n: {d: resumer(v, cat_e, num) for d, v in j.items()} for n, j in ent.items()}
        lien = "host" if type_ == "user" else "user"
        app_set = set(range(jours_app))
        pp = pairs_prior(R, app_set, lien, prior.get(lien, {})) if pairs and lien in cat_e else {}
        tot_e, met = {}, {}
        for nom in R:
            app = sorted(d for d in R[nom] if d < jours_app)
            if len(app) < 5: continue
            total = Profil()
            for d in app: total.ajouter(R[nom][d])
            tot_e[nom] = (total, app); met[nom] = metriques(total, lien)
        if len(met) >= 20:                                  # comparaison à la population : l'apprentissage est-il lui-même suspect ?
            Mx = np.array(list(met.values())); med = np.median(Mx, 0)
            ech = np.maximum(1.48 * np.median(np.abs(Mx - med), 0), np.array([.03, .05, .7, 1.0]))
            noms_m = ["taux d'échecs", "part de nuit", "nombre de correspondants", "volume"]
            for nom, v in met.items():
                zz = (v - med) / ech; forts = [f"{noms_m[i]} {v[i]:.2f} (population {med[i]:.2f})" for i in range(4) if zz[i] > 3]
                if len(forts) >= 2: douteux[f"{type_}:{nom}"] = forts
        for nom, (total, app) in tot_e.items():
            pe = dict(prior); 
            if nom in pp: pe[lien] = pp[nom]
            cal = []
            for d in app:                                    # « un jour retiré à la fois »
                p = Profil(); p.c = defaultdict(Counter, {k: v.copy() for k, v in total.c.items()}); p.ajouter(R[nom][d], -1)
                for x in app:
                    if x != d:
                        for k, v in R[nom][x]["n"].items(): p.n[k] += v
                        p.vol.append(R[nom][x]["vol"]); p.ech.append(R[nom][x]["echecs"])
                cal.append(p.mesurer(R[nom][d], pe, champs)[0])
            V = np.array(cal); mu = V.mean(0); sd = np.maximum(V.std(0), .3)
            s = np.sort(np.clip((V - mu) / sd, 0, 8), 1)[:, -2:].sum(1); ms, ss = s.mean(), max(s.std(), .5)
            profils[f"{type_}:{nom}"] = {
                "jours_observes": len(app),
                "heures_habituelles": sorted(int(h) for h, v in total.c["heure"].items() if v > .03 * sum(total.c["heure"].values())),
                "evenements_par_jour": round(float(np.expm1(np.median(total.vol)))),
                "echecs_par_jour_median": round(float(np.expm1(np.median(total.ech))), 1),
                "valeurs": {k: {x: round(v / sum(c.values()), 3) for x, v in c.most_common(8)} for k, c in total.c.items() if k != "heure" and c},
                "mesures": {k: {"mediane": round(float(np.expm1(np.median(v))), 1), "p95": round(float(np.expm1(np.quantile(v, .95))), 1)} for k, v in total.n.items() if v}}
            if f"{type_}:{nom}" in douteux: profils[f"{type_}:{nom}"]["apprentissage_douteux"] = douteux[f"{type_}:{nom}"]
            for d in sorted(k for k in R[nom] if k >= jours_app):
                m, neuf, detail = total.mesurer(R[nom][d], pe, champs)
                z = np.clip((m - mu) / sd, 0, 8); brut = np.sort(z)[-2:].sum(); zs = (brut - ms) / ss
                why = [detail.get(champs[i], champs[i]) for i in np.argsort(z)[::-1][:3] if z[i] > 2]
                if not why: why = [t for t in detail.values() if " nouveau : " in t][:3]
                scores.append({"type": type_, "entite": nom, "jour": d, "score": float(zs), "nouveaute": float(neuf), "raisons": why})
                if (type_, nom, d) in confirmes or zs <= 2.5: total.ajouter(R[nom][d])   # quarantaine
    q = lambda k: max(np.quantile([s[k] for s in scores], .99), 1e-9) if scores else 1
    qs, qn = q("score"), q("nouveaute")
    for s in scores: s["priorite"] = max(s["score"] / qs, s["nouveaute"] / qn)
    return profils, scores, {"catégoriels": cat, "numériques": num, "ignorés": ignores, "profils douteux": sorted(douteux)}, dict(liens_jour)

def incidents(alertes, liens_jour):
    """Une attaque = une ligne : les alertes d'une machine sont rattachées à l'utilisateur qui l'a utilisée ce jour-là."""
    users = {(a["entite"], a["jour"]): a for a in alertes if a["type"] == "user"}
    inc = {k: {"jour": k[1], "user": k[0], "machines": [], "priorite": a["priorite"], "raisons": list(a["raisons"])} for k, a in users.items()}
    seuls = []
    for a in alertes:
        if a["type"] != "host": continue
        pere = [u for u in liens_jour.get(("host", a["entite"], a["jour"]), ()) if (u, a["jour"]) in inc]
        if pere:
            i = inc[(pere[0], a["jour"])]; i["machines"].append(a["entite"]); i["priorite"] = max(i["priorite"], a["priorite"]); i["raisons"] += a["raisons"][:1]
        else: seuls.append({"jour": a["jour"], "user": "", "machines": [a["entite"]], "priorite": a["priorite"], "raisons": a["raisons"]})
    return list(inc.values()) + seuls

if __name__ == "__main__":
    a = sys.argv[1:]
    def opt(n, d):
        if n in a: i = a.index(n); v = a[i+1]; del a[i:i+2]; return v
        return d
    jours, annee, conf = int(opt("--jours", 30)), opt("--annee", None), opt("--confirmes", None)
    ok = frozenset((r[0], r[1], int(r[2])) for r in csv.reader(open(conf))) if conf else frozenset()
    p = Parseur(int(annee) if annee else None)
    with open("rejets.log", "w") as rej: evs = [e for f in a for e in p.fichier(f, rej)]
    if not evs: sys.exit("aucun événement reconnu : voir rejets.log")
    evs.sort(key=lambda e: e["ts"])
    profils, scores, champs, liens = analyser(evs, jours, ok)
    json.dump(profils, open("profils.json", "w"), ensure_ascii=False, indent=1)
    open("champs.txt", "w").write("\n".join(f"{k} : {', '.join(v)}" for k, v in champs.items()) + "\n")
    w = csv.writer(open("alertes.csv", "w")); w.writerow(["type", "entite", "jour", "priorite", "raisons"])
    for s in sorted(scores, key=lambda s: -s["priorite"])[:500]:
        w.writerow([s["type"], s["entite"], s["jour"], round(s["priorite"], 2), " | ".join(s["raisons"])])
    top = sorted(scores, key=lambda s: -s["priorite"])[:max(20, 3 * len({s["jour"] for s in scores}))]
    w = csv.writer(open("incidents.csv", "w")); w.writerow(["jour", "utilisateur", "machines", "priorite", "raisons"])
    for i in sorted(incidents(top, liens), key=lambda i: -i["priorite"]): w.writerow([i["jour"], i["user"], " ".join(i["machines"]), round(i["priorite"], 2), " | ".join(dict.fromkeys(i["raisons"]))])
    print(f"{len(evs)} événements, {p.stats['rejets']} lignes rejetées, {len(profils)} profils")
