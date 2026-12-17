# detection-lab

Deteksjon av angrep i Kubernetes mens systemet kjører, med Falco i et lokalt kind cluster.

Jeg simulerte fire vanlige angrep inne i en pod og sjekket om Falco oppdaget dem. Etterpå skrev jeg en egen regel for noe standardreglene ikke fanget, og fjernet falske positiver uten å skjule ekte angrep.

Alt er gjort lokalt i WSL2 med Docker. Det er ikke brukt Azure, AWS eller andre skytjenester.

## Hva prosjektet viser

| Del | Resultat |
|---|---|
| Oppsett | Falco kjører i kind med den moderne eBPF driveren |
| Angrepssimuleringer | 4 av 4 angrep ble oppdaget |
| Egen regel | Fanger lesing av service account token, som ingen standardregel fanget |
| Justering | 2 falske positiver fjernet, ekte angrep blir fortsatt fanget |
| Vurdering av regler | Fant en MITRE tag i Falco som ikke passer med det regelen oppdager |

## Miljø

| Komponent | Versjon |
|---|---|
| Windows med WSL2 (Ubuntu) | Kjerne 6.18 |
| Docker | Kjører i Ubuntu |
| kind | Kubernetes 1.37 |
| Helm | 3.22 |
| Falco | Helm chart fra falcosecurity, driver `modern_ebpf` |

## Filer

| Fil | Innhold |
|---|---|
| `egne-regler.yaml` | Min egen regel og unntakene for falske positiver |
| `bilder/` | Skjermbilder fra hvert steg, nummerert i rekkefølge |

## Slik setter du det opp

Sjekk at kjernen støtter Falco. Den moderne driveren trenger kjerne 5.8 eller nyere og BTF.

```bash
uname -r
ls /sys/kernel/btf/vmlinux
```

Lag cluster og installer Falco:

```bash
kind create cluster --name falco-lab
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update
kubectl create namespace falco
helm install falco falcosecurity/falco -n falco --set driver.kind=modern_ebpf --set tty=true
```

Legg til egne regler:

```bash
helm upgrade falco falcosecurity/falco -n falco --reuse-values -f egne-regler.yaml
```

Følg varslene i en egen terminal:

```bash
kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco -f
```

## 1. Oppsett

Før installasjon sjekket jeg at kjernen i WSL2 var ny nok og hadde BTF. Helm manglet, så jeg installerte det med det offisielle skriptet i stedet for snap, fordi snap ofte fungerer dårlig i WSL.

![Miljøsjekk](bilder/01_oppsett_miljosjekk_og_helm.png)

Clusteret ble laget med kind. Noden sto som NotReady i starten, fordi nettverket ikke var ferdig, og ble Ready etter under to minutter.

![Cluster klart](bilder/02_oppsett_cluster_ready.png)

![Installasjon av Falco](bilder/03_oppsett_installer_falco.png)

Falco kjører uten restarter. Loggen viser at den bruker den moderne eBPF driveren, og da leser den systemkall direkte fra kjernen. Advarselen om BPF iterators kommer av at Falco kjører inne i en container i kind. Den påvirker ikke deteksjon av nye prosesser.

![Falco kjører](bilder/04_oppsett_falco_2av2_running.png)

![Modern BPF](bilder/05_oppsett_modern_bpf_bevis.png)

Som mål for angrepene brukte jeg en vanlig nginx pod.

![Testpod](bilder/06_oppsett_testpod_laget.png)

## 2. Angrepssimuleringer

| Angrep | Regel som slo ut | Prioritet | MITRE i regelen |
|---|---|---|---|
| Shell i container | Terminal shell in container | Notice | T1059 |
| Lese /etc/shadow | Read sensitive file untrusted | Warning | |
| Kjøre ny binærfil | Drop and execute new binary in container | Critical | TA0003 |
| Kontakte Kubernetes API | Contact K8S API Server From Container | Notice | T1565 |

### Angrep 1: Shell i container

```bash
kubectl exec -it testpod -- bash
```

Å åpne et shell er ofte det første en angriper gjør. Falco oppdaget det og viste pod, image og at det kjørte som root.

![Kommando](bilder/08_angrep1_shell_kommando.png)

![Varsel](bilder/09_angrep1_shell_varsel.png)

Regelen er tagget med T1059 (Command and Scripting Interpreter). Prioriteten er bare Notice, fordi `kubectl exec` også brukes til vanlig feilsøking. I et ekte miljø ville jeg vurdert å sette den høyere for produksjonspods.

![Regel](bilder/10_angrep1_regel_T1059.png)

### Angrep 2: Lese passordfilen

```bash
kubectl exec testpod -- cat /etc/shadow
```

Filen hadde ingen ekte passord, men forsøket i seg selv er et tegn på angrep.

![Kommando](bilder/11_angrep2_shadow_kommando.png)

Her kom det ikke noe varsel om shell, fordi kommandoen ble kjørt uten terminal. Hvis Falco bare hadde hatt shell regelen, ville dette gått under radaren. Det var regelen for sensitive filer som fanget det.

![Varsel](bilder/12_angrep2_shadow_varsel.png)

### Angrep 3: Kjøre et nytt program

```bash
kubectl exec testpod -- sh -c "cp /bin/ls /tmp/verktoy && /tmp/verktoy"
```

Dette etterligner en angriper som laster ned sitt eget verktøy og kjører det.

![Kommando](bilder/13_angrep3_verktoy_kommando.png)

Falco ga et Critical varsel fordi filen ikke var en del av det originale imaget (`EXE_UPPER_LAYER`).

![Varsel](bilder/14_angrep3_verktoy_varsel.png)

Regelen er tagget med TA0003 (Persistence). Jeg mener den like gjerne kunne vært tagget som Execution, siden det handler om å kjøre et nytt verktøy.

![Regel](bilder/15_angrep3_regel_TA0003.png)

### Angrep 4: Kontakte Kubernetes API

```bash
kubectl exec testpod -- curl -sk https://kubernetes.default.svc
```

Poden nådde API-et, men fikk 403 fordi forespørselen ble sendt uten token. RBAC stoppet tilgangen.

![403](bilder/16_angrep4_api_403.png)

Falco oppdaget forsøket selv om det ble avvist. RBAC gir beskyttelse, Falco gir innsyn.

![Varsel](bilder/17_angrep4_api_varsel.png)

Regelen er tagget med `mitre_discovery` og T1565. T1565 er Data Manipulation i MITRE ATT&CK, som hører til Impact og ikke Discovery. En bedre match er T1613 Container and Resource Discovery.

![Regel](bilder/18_angrep4_regel_T1565.png)

## 3. Egen regel

Tokenet i `/var/run/secrets/kubernetes.io/serviceaccount/token` gir tilgang til Kubernetes API. Det er noe en angriper ofte går etter. Ingen av standardreglene til Falco varslet når det ble lest, så jeg skrev en egen regel.

```yaml
- rule: Lesing av service account token
  desc: Noen leste Kubernetes tokenet inne i en container
  condition: >
    open_read and container
    and fd.name startswith /var/run/secrets/kubernetes.io/serviceaccount
    and proc.name in (cat, head, tail, less, more)
  output: "Token lest i container (prosess=%proc.name fil=%fd.name pod=%k8s.pod.name)"
  priority: WARNING
  tags: [container, mitre_credential_access, T1528]
```

Regelen ser bare på programmer en person bruker for å lese filer. Appen selv leser tokenet på andre måter, så den gir ikke varsel ved vanlig drift.

![Regelfil](bilder/19_egen_regel_filen.png)

![Oppgradering](bilder/20_egen_regel_helm_upgrade_rev2.png)

![Lastet](bilder/21_egen_regel_lastet_ok.png)

Jeg testet med `> /dev/null`, slik at filen ble lest uten at tokenet ble vist på skjermen eller i bildene.

![Test](bilder/22_egen_regel_test_uten_token_synlig.png)

![Varsel](bilder/23_egen_regel_varsel.png)

## 4. Justering av falske positiver

Falco ga to varsler før noe angrep var startet:

| Varsel | Årsak |
|---|---|
| Executing binary not part of base image, `process=mount` | kubelet monterte tokenet til en ny pod. Siden kind kjører noden som en container, ser Falco `mount` som en ny fil |
| Log files were tampered, `dpkg.log` | containerd pakket ut et nytt image på noden |

Begge kommer av at kind kjører Kubernetes inne i Docker. På vanlige servere ville de ikke dukket opp.

![Mount](bilder/07_problem_falsk_positiv_mount.png)

Jeg la til to smale unntak. De gjelder bare nøyaktig disse hendelsene. `mount` inne i en pod og endring av logger inne i en container gir fortsatt varsel.

```yaml
- rule: Drop and execute new binary in container
  condition: and not (proc.name = mount and proc.cmdline contains "kubernetes.io~projected")
  override:
    condition: append

- rule: Clear Log Activities
  condition: and not (container.id = host and fd.name startswith /var/lib/containerd/)
  override:
    condition: append
```

![Regelnavn](bilder/24_justering_sjekk_regelnavn.png)

### Første forsøk feilet

Etter oppdateringen kom begge de falske positivene tilbake da en ny pod startet.

![Testpod2](bilder/25_justering_forsok1_testpod2.png)

![Feilet](bilder/26_justering_forsok1_feilet.png)

Jeg sjekket filen med `cat` i stedet for å anta at den var riktig. Unntakene var aldri blitt lagret, så Falco lastet bare den egne regelen.

![Årsak](bilder/27_justering_arsak_unntak_manglet.png)

Jeg la dem inn på nytt med `cat >>` i stedet for nano.

![Fil med unntak](bilder/28_justering_fil_med_unntak.png)

![Revisjon 3](bilder/29_justering_helm_upgrade_rev3.png)

### Andre forsøk

For å teste startet jeg en ny pod med et image som ikke var brukt før. Da måtte både montering av token og utpakking av image skje på nytt.

![Testpod3](bilder/30_justering_testpod3.png)

Ingen falske positiver kom. Et ekte angrep i samme pod ble fortsatt fanget som Critical.

![Virker](bilder/31_justering_virker_BEVIS.png)

### Funn

1. Alle fire angrep ble oppdaget med standardreglene.
2. Én regel dekker ikke alt. Shell regelen fanget ikke `kubectl exec` uten terminal, men en annen regel gjorde det.
3. Standardreglene fanget ikke lesing av service account token. Min egen regel fyller det hullet.
4. MITRE taggene i Falco bør sjekkes. T1565 på API regelen passer ikke med det regelen oppdager.
5. Flere varsler har lav prioritet (Notice). Det gir mindre støy, men kan gjøre at viktige varsler blir oversett.
6. kind gir egne falske positiver. De bør fjernes med smale unntak, ikke ved å slå av regler.

## Begrensninger

1. Ett cluster med én node, kjørt lokalt. Resultatene sier ingenting om ytelse eller støy i et stort miljø.
2. Angrepene er enkle og kjent på forhånd. En ekte angriper vil prøve å unngå reglene, for eksempel ved å bruke andre programmer enn `cat` for å lese tokenet.
3. Varslene ble bare lest i loggen. De ble ikke sendt videre til en SIEM eller et varslingssystem.
4. Unntakene er laget for kind og bør ikke brukes uendret i et ekte cluster.

## Relaterte prosjekter

1. [vault-lab](https://github.com/Hmz2k/vault-lab): hemmelighetshåndtering med Vault
2. [k8s-rbac-lab](https://github.com/Hmz2k/k8s-rbac-lab): tilgangsstyring med RBAC i Kubernetes

Sammen dekker de tre prosjektene hemmeligheter, tilgang og deteksjon på samme type plattform.
