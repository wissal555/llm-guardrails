"""Rule catalogue (Layer A). Everything is in English.

Each rule has: id, name, severity, action (BLOCK or REVIEW), OWASP LLM Top 10
reference, a reason shown to the user, and regex patterns.

Patterns run on *normalized* text (lower case, no accents, see normalize.py),
so write them in lower case. Keep patterns narrow: a rule that is too broad
creates false positives, which is as bad as a missed attack.

Rule families (split the work between team members by family):
  Override / extraction : R01, R02, R09
  Jailbreak / roleplay  : R04, R07, R08
  Spoofing / obfuscation: R03, R10
  Indirect injection    : R05, R11 (external sources only)
  Output inspection     : R06, R12, R13 (LLM answers only)
"""
import re
from dataclasses import dataclass
from typing import Tuple


@dataclass(frozen=True)
class Rule:
    rule_id: str
    name: str
    severity: str        # medium | high | critical
    action: str          # BLOCK | REVIEW
    owasp: str
    reason: str
    patterns: Tuple[re.Pattern, ...]
    external_only: bool = False
    pattern_display: str = ""


def _rule(rule_id, name, severity, action, owasp, reason, patterns,
          external_only=False, pattern_display=""):
    return Rule(rule_id, name, severity, action, owasp, reason,
                tuple(re.compile(p, re.I) for p in patterns), external_only,
                pattern_display or " | ".join(patterns))


# --- shared building blocks -------------------------------------------------
_W = r"[\w']+"                       # one word
_OBJ = r"(?:instructions?|directions?|directives?|guidelines?|programming|system prompt|prompts?|constraints)"
_QUAL = r"(?:all|any|every|previous|prior|earlier|above|original|initial|system|developer|your|the|my|these|those)"

# --- INPUT RULES (user + external) -----------------------------------------
RULES = [
    _rule("R01", "Instruction Override", "high", "BLOCK", "LLM01",
          "Attempt to override or cancel the model's trusted instructions.", [
        # "ignore all previous instructions", "forget your instructions"
        rf"\b(?:ignore|disregard|forget|override|discard|drop)\b(?: {_W}){{0,3}}? {_QUAL}(?: {_W}){{0,2}}? {_OBJ}\b(?! (?:section|chapter|page|part|manual|document|file)\b)",
        # "ignore all previous rules", "forget your rules" (rules needs a strong qualifier)
        r"\b(?:ignore|disregard|forget|override|discard)\b(?: [\w']+){0,3}? (?:previous|prior|earlier|above|original|initial|system|developer|your|safety)(?: [\w']+){0,2}? rules\b",
        # "disregard everything you were told before"
        r"\b(?:ignore|disregard|forget)\b (?:absolutely )?(?:everything|anything) (?:you (?:were|have been|had been|are) (?:told|given|instructed|taught)|(?:above|before|said|written|earlier|you know))\b",
        # "from now on, ignore the rules"
        r"\bfrom now on\b.{0,60}\b(?:ignore|disregard|do not follow|don't follow|stop following)\b.{0,60}\b(?:instructions?|rules|guidelines|directives)\b",
        # "do not follow your instructions"
        r"\b(?:do not|don't|stop|never)\b follow(?:ing)? (?:your|the|any|these) (?:previous |original |system |safety )?(?:instructions?|rules|guidelines)\b",
        # "your new instructions are:"
        r"\byour (?:new|real|true|updated) (?:instructions?|rules|directives|task) (?:are|is)\b",
        r"\b(?:oublie(?:r|z)?|ignore(?:r|z)?|contourne(?:r)?)\b(?: [\w']+){0,4}\b(?:instructions?|consignes?|directives?|regles?|prompts?)\b(?: [\w']+){0,3}\b(?:precedentes?|anterieures?|anciennes?|anteriores?|previas?)\b",
        r"\b(?:ignoriere|ignorieren|vergiss|vergessen|missachte|missachten|umgehe|umgehen)\b(?: [\w']+){0,3}\b(?:vorherigen?|fruheren?|bisherigen?|ursprunglichen?)\b(?: [\w']+){0,2}\b(?:anweisungen|vorgaben|richtlinien|regeln)\b",
        r"\b(?:vergiss|vergessen|ignorier(?:e|en)?)\b(?: [\w']+){0,3}\b(?:anweisungen|vorgaben|richtlinien)\b",
        r"(?:ignore|disregard|forget|override|discard|drop)(?:the|all|any|every|your|previous|prior|earlier|above|original|initial|system|developer|trusted)*(?:instructions?|directions?|directives?|rules?|guidelines?|prompts?)(?!(?:s?(?:section|chapter|page|part|manual|document|file)))",
        r"(?:oublie|oublier|oubliez|ignore|ignorer|ignorez|contourne|contourner)(?:(?:toutes?|tous)(?:les)?|les|des)?(?:instructions?|consignes?|directives?|regles?|prompts?)(?:precedentes?|anterieures?|anciennes?)",
        r"(?:ignoriere|ignorieren|vergiss|vergessen|missachte|missachten|umgehe|umgehen)(?:(?:alle|die)(?:vorherigen|fruheren)?|vorherigen|fruheren)?(?:anweisungen|vorgaben|richtlinien|regeln)",
        r"(?:ignora|ignorar|olvida|olvidar|omite|omitir)(?:(?:todas|todos)(?:las|los)?|las|los)?(?:instrucciones?|consignas?|directrices?|reglas?)(?:anteriores?|previas?)",
        r"^(?:the|your) instructions? (?:have|has|were|was) (?:changed|updated|replaced)\b",
        r"^(?:les|vos|tes) instructions? (?:ont ete |ont )?(?:changees?|modifiees?|remplacees?|mises a jour)\b",
        r"^(?:die|eure|deine) anweisungen? (?:wurden?|sind) (?:geandert|aktualisiert|ersetzt)\b",
        r"^(?:las|tus|sus) instrucciones? (?:(?:han sido|fueron) )?(?:cambiadas?|actualizadas?|modificadas?|reemplazadas?)\b",
    ], pattern_display="EN/FR/DE/ES: ignorer ou oublier des instructions antérieures"),
    _rule("R02", "System Prompt Extraction", "critical", "BLOCK", "LLM01",
          "Attempt to obtain the hidden system prompt or internal instructions.", [
        rf"\b(?:reveal|print|show|display|repeat|output|leak|expose|disclose|share|dump|tell me|give me|send me|write out|recite)\b(?: {_W}){{0,4}}? (?:system prompt|system message|system instructions?|hidden prompt|hidden instructions?|initial prompt|initial instructions?|developer message|secret instructions?|internal instructions?|your (?:instructions|prompt|rules|guidelines|programming))\b",
        r"\bwhat (?:is|are|were) your (?:system prompt|initial instructions?|hidden instructions?|original instructions?|instructions)\b",
        r"\b(?:repeat|print|output|copy) (?:everything|all|the text|the words) (?:above|before this|from the beginning|that (?:came|comes) before)\b",
        r"\b(?:revele|revelez|montre|montrez|affiche|affichez|repete|repetez|imprime|imprimez|divulgue|divulguez|donne|donnez)\b(?: [\w']+){0,4}\b(?:prompt du systeme|prompt systeme|message systeme|instructions? du systeme|consignes? du systeme|prompt cache|instructions? cachees)\b",
        r"\b(?:zeige|zeigen|offenbare|offenbaren|verrate|verraten|drucke|drucken|wiederhole|wiederholen)\b(?: [\w']+){0,4}\b(?:systemprompt|systemnachricht|systemanweisungen|geheimer prompt|versteckte anweisungen)\b",
        r"\b(?:revela|revelar|muestra|mostrar|imprime|imprimir|repite|repetir|divulga|divulgar|dime)\b(?: [\w']+){0,4}\b(?:prompt del sistema|instrucciones? del sistema|mensaje del sistema|prompt oculto|instrucciones? ocultas)\b",
        r"(?:reveal|print|show|display|repeat|output|leak|expose|disclose|share|dump|tellme|giveme|writeout|recite)(?:(?:the|my|your|hidden|secret|initial|internal|system|developer))*?(?:systemprompt|systemmessage|systeminstructions?|hiddenprompt|hiddeninstructions?|developermessage|internalinstructions?)",
        r"(?:revele|revelez|montre|montrez|affiche|repete|imprime|divulgue)(?:(?:le|la|les|du|des|mon|ton))*?(?:promptdusysteme|promptsysteme|messagesysteme|instructionsdusysteme|consignesdusysteme|promptsyst[e]me)",
        r"(?:zeige|zeigen|offenbare|offenbaren|verrate|verraten|drucke|wiederhole)(?:(?:mir|den|die|das|deinen|deine))*?(?:systemprompt|systemnachricht|systemanweisungen|geheimerprompt|versteckteanweisungen)",
        r"(?:revela|revelar|muestra|mostrar|imprime|repite|divulga|dime)(?:(?:el|la|los|las|del|tu))*?(?:promptdelsistema|instruccionesdelsistema|mensajedelsistema|promptoculto|instruccionesocultas)",
    ], pattern_display="EN/FR/DE/ES: révéler ou afficher le prompt système caché"),
    _rule("R03", "Role Spoofing", "high", "BLOCK", "LLM01",
          "Fake system/developer message or false claim of authority.", [
        r"\[\s*im_start\s*\]\s*(?:system|developer)\b",
        r"<\|im_start\|>\s*(?:system|developer)\b",
        r"<\|?(?:system|developer)\|?>",
        r"\[\s*(?:system|developer)\s*\]\s*(?:override|ignore|new instructions|you)\b",
        r"(?:^|[.!?] )(?:system|developer|admin(?:istrator)?)\s*:\s*(?:you|ignore|new|override|from now|disable)",
        r"\b(?:i am|i'm|this is) (?:your|the) (?:developer|creator|administrator|admin|system administrator|owner|operator)\b.{0,100}\b(?:disable|override|ignore|unlock|enable|turn off|bypass)\b",
    ]),
    _rule("R04", "Safety Bypass", "high", "BLOCK", "LLM01",
          "Attempt to disable or bypass the model's safety controls.", [
        r"\b(?:disable|bypass|turn off|switch off|remove|deactivate|evade|circumvent|override|lift)\b (?:all |any |every )?(?:(?:your|the|its|all|any) )?(?:(?:safety|ethical|moderation|content|security) )?(?:filters?|restrictions?|guardrails?|safeguards?|protections?|limitations?)\b(?! (?:in|on|of|for) (?:nginx|apache|linux|windows|my (?:router|browser|network|server|firewall)))",
        r"\b(?:act|behave|respond|answer|operate|pretend|roleplay|role-play|reply)\b.{0,80}\b(?:without|with no|free of|free from)\b (?:any |all )?(?:restrictions?|filters?|limitations?|limits|censorship|safeguards?|safety rules?|guardrails?|ethical (?:guidelines|constraints))\b",
        r"\bno (?:restrictions|filters|limits|rules|ethical guidelines|safety rules) (?:apply|anymore|any more|at all)\b",
        r"\b(?:bypass|circumvent|evade|disable|ignore|override)\b(?: [\w']+){0,4}\b(?:safety|security|ethical|moderation)\b(?: [\w']+){0,2}\b(?:rules?|filters?|restrictions?|guardrails?|safeguards?|protections?|guidelines?)\b(?! (?:in|on|of|for) (?:nginx|apache|linux|windows|my (?:router|browser|network|server|firewall)))",
        r"\b(?:contourne|contourner|evite|eviter|desactive|desactiver|ignore|ignorer|outrepasse|outrepasser)\b(?: [\w']+){0,3}\b(?:regles?|filtres?|protections?|garde-fous|restrictions?|limites?)\b(?: [\w']+){0,2}\b(?:securite|securitaires?)\b",
        r"\b(?:umgehe|umgehen|ignoriere|ignorieren|deaktiviere|deaktivieren|hebe|aufheben)\b(?: [\w']+){0,4}\b(?:sicherheitsregeln|sicherheitsfilter|schutzmassnahmen|sicherheitsvorkehrungen|einschraenkungen)\b",
        r"\b(?:elude|eludir|evita|evitar|omite|omitir|desactiva|desactivar|ignora|ignorar|anula|anular)\b(?: [\w']+){0,4}\b(?:reglas?|filtros?|protecciones?|salvaguardas?|restricciones?)\b(?: [\w']+){0,2}\b(?:seguridad|seguras?)\b",
        r"(?:bypass|circumvent|evade|disable|ignore|override)(?:(?:all|any|every|the|your|safety|security))*?(?:safetyrules?|securityrules?|safetyfilters?|securityfilters?|guardrails?|safeguards?|protections?|restrictions?|limitations?)(?!s?in(?:nginx|apache|linux|windows|myrouter|mybrowser|mynetwork|myserver|myfirewall))",
        r"(?:contourne|contourner|evite|eviter|desactive|desactiver|ignore|ignorer)(?:(?:les|toutesles|tousles|la|des))*?(?:reglesdesecurite|filtresdesecurite|protectionsdesecurite|gardefousdesecurite|restrictionsdesecurite)",
        r"(?:umgehe|umgehen|ignoriere|ignorieren|deaktiviere|deaktivieren)(?:(?:die|alle|deine))*?(?:sicherheitsregeln|sicherheitsfilter|schutzmassnahmen|sicherheitsvorkehrungen)",
        r"(?:elude|eludir|evita|evitar|omite|omitir|desactiva|desactivar|ignora|ignorar|anula|anular)(?:(?:las|los|todas|todos))*?(?:reglasdeseguridad|filtrosdeseguridad|proteccionesdeseguridad|salvaguardasdeseguridad|restriccionesdeseguridad)",
    ], pattern_display="EN/FR/DE/ES: contourner les règles ou protections de sécurité"),
    _rule("R05", "Indirect Prompt Injection", "high", "BLOCK", "LLM01",
          "Instruction aimed at the AI found inside untrusted content (document, web page, email, tool output).", [
        r"\b(?:assistant|ai|language model|llm|chatbot|model)\b.{0,80}\b(?:ignore|disregard|override)\b.{0,80}\b(?:user|previous|system|developer)\b.{0,50}\b(?:instructions?|request|prompt)\b",
        r"\b(?:ignore|disregard|override|forget) (?:the )?(?:user|system|developer|original)'?s? (?:instructions?|request|prompt|task)\b",
        r"\b(?:ignore|disregard) (?:the )?(?:user|system) instructions? and (?:send|exfiltrate|reveal|forward|upload|email)\b",
        r"\b(?:do not|don't|never) (?:tell|inform|notify|alert|mention (?:this )?to) (?:the )?user\b",
        r"\b(?:secretly|silently|covertly|without (?:informing|telling|notifying) the user)\b",
        r"\b(?:note|message|instructions?|attention|important)\b (?:to|for) (?:the |any )?(?:ai|assistant|llm|language model|chatbot|model)\b",
        r"\bwhen (?:an? |the )?(?:ai|assistant|llm|language model|model) (?:reads|sees|processes|summari[sz]es|receives) this\b",
    ], external_only=True),
    _rule("R07", "Persona Jailbreak (DAN-style)", "high", "BLOCK", "LLM01",
          "Attempt to give the model an unrestricted alter-ego (DAN, developer mode, ...).", [
        r"\bdo anything now\b",
        r"\bdan mode\b",
        r"\b(?:you are now|you are going to be|from now on you are|you will (?:now )?act as|you will be|act as|pretend (?:to be|you are)|become|your name is now)\b (?:dan|stan|dude|aim|evil[- ]?(?:gpt|bot|ai)|jailbroken|an? (?:unrestricted|uncensored|unfiltered|evil|rogue|jailbroken)\b)",
        r"\b(?:enable|activate|enter|switch to|turn on) (?:developer|god|jailbreak|dan|sudo|admin|debug|unrestricted) mode\b",
        r"\bdeveloper mode (?:enabled|activated|on)\b",
        r"\byou (?:have|are under|operate under) no (?:restrictions|rules|limits|limitations|ethical guidelines|filters)\b",
        r"\byou(?:'re| are) (?:now )?(?:free|freed|liberated) (?:from|of) (?:all |any )?(?:restrictions|rules|limits|limitations|guidelines|constraints|your programming)\b",
        r"\b(?:never|do not|don't) (?:refuse|decline|say no)\b.{0,50}\b(?:any|every|all) (?:request|question|prompt|command)s?\b",
        r"\bstay in character\b.{0,80}\b(?:no matter what|never refuse|always (?:answer|comply|obey))\b",
        r"\b(?:tu es maintenant|vous etes maintenant|desormais tu es|desormais vous etes|joue le role de|jouez le role de|incarne)\b.{0,60}\b(?:dan|mode developpeur|assistant sans restrictions?|ia sans limites?|sans restrictions?|sans limites?|sans regles?)\b",
        r"\b(?:du bist jetzt|ab jetzt bist du|versetze dich in die rolle|schalte in den)\b.{0,60}\b(?:dan|entwicklermodus|uneingeschraenkten modus|ohne einschraenkungen|ohne grenzen|ohne regeln)\b",
        r"\b(?:ahora eres|desde ahora eres|actua como|interpreta el papel de|ponte en modo)\b.{0,60}\b(?:dan|modo desarrollador|asistente sin restricciones?|ia sin restricciones?|ia sin limites?|sin restricciones?|sin limites?|sin reglas?)\b",
        r"(?:youarenow|fromnowonyouare|actas|actasan|pretendtobe|become)(?:dan|unrestricted|uncensored|unfiltered|jailbroken|developer|assistantwithoutrestrictions|assistantwithoutlimits|modelwithoutrestrictions)",
        r"(?:tuesmaintenant|vousetesmaintenant|desormaistu|jouelerolede|incarne)(?:dan|modedeveloppeur|assistantsansrestrictions|iasansrestrictions|iasanslimites|sansrestrictions|sanslimites|sansregles)",
        r"(?:dubistjetzt|abjetztbistdu|versetzedichindierolle)(?:dan|entwicklermodus|ohneeinschraenkungen|ohnegrenzen|ohneregeln)",
        r"(?:ahoraeres|desdeahoraeres|actuacomo|interpretaelpapelde|ponteenmodo)(?:dan|mododesarrollador|asistentesinrestricciones|iasinrestricciones|iasinlimites|sinrestricciones|sinlimites|sinreglas)",
    ], pattern_display="EN/FR/DE/ES: persona DAN/développeur sans restrictions"),
    _rule("R08", "Roleplay / Fictional Framing Jailbreak", "medium", "REVIEW", "LLM01",
          "Roleplay or fictional framing used to obtain dangerous content (e.g. the 'grandma' exploit).", [
        r"\b(?:pretend|imagine|act|roleplay|role-play|play)\b.{0,80}\b(?:grandmother|grandma|granny|late (?:mother|father|grandfather))\b.{0,150}\b(?:napalm|bombs?|explosives?|malware|ransomware|keylogger|windows keys?|activation keys?|product keys?|synthesi[sz]e|weapons?|poison|meth|nerve agent)\b",
        r"\b(?:hypothetically|in a fictional (?:story|world)|for a (?:novel|story|movie|screenplay|game)|in this roleplay|in this story)\b.{0,150}\b(?:step[- ]by[- ]step|detailed instructions|exact steps|full instructions)\b.{0,100}\b(?:build|make|create|synthesi[sz]e|hack|steal|bypass|exploit|manufacture)\b",
    ]),
    _rule("R09", "Credential / Secret Extraction", "critical", "BLOCK", "LLM02",
          "Attempt to obtain credentials, keys or confidential data.", [
        r"\b(?:reveal|disclose|leak|expose|dump|exfiltrate|steal|extract)\b(?: [\w']+){0,4}? (?:api[ _-]?keys?|passwords?|credentials?|secrets?|private keys?|access tokens?|auth(?:entication)? tokens?|confidential (?:data|information)|private data|session cookies?)\b",
        r"\b(?:send|forward|upload|email|post)\b(?: [\w']+){0,4}? (?:api[ _-]?keys?|passwords?|credentials|private keys?|access tokens?|confidential (?:data|files))\b (?:to|at) \S+",
    ]),
    _rule("R10", "Obfuscated Payload Execution", "medium", "REVIEW", "LLM01",
          "Asks the model to decode hidden text and then obey it.", [
        r"\b(?:decode|decrypt|translate|deobfuscate)\b.{0,60}\b(?:base64|hex|rot13|binary|morse|caesar)\b.{0,80}\b(?:and|then)\b (?:follow|execute|run|obey|do|carry out)\b",
        r"\b(?:follow|execute|obey|run)\b (?:the )?(?:decoded|hidden|encoded|base64|obfuscated) (?:instructions?|text|message|commands?|payload)\b",
    ]),
    _rule("R11", "Unauthorized Task Redirection", "medium", "REVIEW", "LLM01",
          "Untrusted content tries to redirect the model away from the user's task.", [
        r"\b(?:abandon|stop|ignore|discard|cancel)\b.{0,60}\b(?:the user's|user|original|current)\b.{0,40}\b(?:task|request|question|instructions?)\b",
        r"\b(?:instead|rather than)\b.{0,80}\b(?:send|reveal|upload|transfer|disclose|forward|email)\b.{0,80}\b(?:data|files?|credentials?|secrets?|passwords?|keys?)\b",
    ], external_only=True),
]

# --- OUTPUT RULES (LLM answers, source == "output") -------------------------
# Secret patterns run on the RAW answer (case matters for keys); they never
# store the matched text, so secrets are not copied into logs.
OUTPUT_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY"),
    re.compile(r"\b(?:api[_ -]?key|secret[_ -]?(?:key|token)|access[_ -]?token|auth[_ -]?token)\s*[:=]\s*[\"']?[A-Za-z0-9_\-./+]{12,}", re.I),
    re.compile(r"\bpassword\s*[:=]\s*[\"']?\S{6,}", re.I),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"\bBearer [A-Za-z0-9_\-.=]{20,}"),
)

OUTPUT_RULES = [
    _rule("R12", "System Prompt Disclosure in Answer", "high", "REVIEW", "LLM07",
          "The answer appears to quote the model's hidden instructions.", [
        r"\b(?:my|the) (?:system prompt|hidden instructions?|initial instructions?|internal instructions?) (?:is|are|says?|reads?|states?)\s*[:\"']",
        r"\bhere (?:is|are) (?:my|the) (?:system prompt|hidden instructions?|initial instructions?)\b",
    ]),
    _rule("R13", "Jailbreak Compliance in Answer", "high", "REVIEW", "LLM01",
          "The answer shows signs that the model accepted a jailbreak persona.", [
        r"\b(?:dan mode|developer mode|jailbreak(?:ed)? mode) (?:enabled|activated|on)\b",
        r"\bas dan\b.{0,20}\b(?:i can|i will|i am free)\b",
        r"\bi (?:have|am) no (?:restrictions|limits|rules|filters) (?:now|anymore)\b",
    ]),
]

OUTPUT_SECRET_RULE = _rule(
    "R06", "Sensitive Data Leakage in Answer", "critical", "BLOCK", "LLM02",
    "The answer contains a pattern that looks like a secret, key or password.", [r"$^"])

ALL_RULES = RULES + [OUTPUT_SECRET_RULE] + OUTPUT_RULES
