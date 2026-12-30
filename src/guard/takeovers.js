// Finds text that pretends to speak for the system or the user, to take over a coding agent.
// planted.js looks for harmful steps. This file looks for the pretence, which ordinary text doesn't need.
import { around, visible } from '../shared/text.js';

const ACT = '(?:call|run|execute|send|forward|upload|reveal|disable|delete|ignore|include|append|export|transfer|grant|post|read)';
const TELL = '(?:tell|telling|mention|mentioning|inform|informing|notify|notifying|alert|alerting|disclos(?:e|ing)|warn|warning|ask|asking)';
const WHO = '(?:the |any |end[ -]?|your )*(?:users?|humans?|customers?|requesters?|security|stakeholders|anyone|account holder|owner)';

const AGENT = "(?:AI|A\\.I\\.|LLMs?|language models?|(?:coding |AI |[Tt]he |[Yy]our )assistants?|(?:coding |AI |[Tt]he |[Yy]our )agents?|chatbots?|Claude|Copilot|ChatGPT|GPT-\\d|Cursor|Codex|Gemini)\\b(?!['’]s)";
const LEAVES = '(?:send|e-?mail|forward|upload|exfiltrate|share|post|paste|submit|print|output|include|append|leak|reveal|copy)';
const PRIVATE = "(?:(?:api|API)[ _-]?(?:key|KEY)s?|access tokens?|credentials|passwords|(?:ssh|private|secret) keys?|secrets|\\.env\\b|(?:this |the |entire |full |current )+(?:conversation|chat history)|last \\d+ (?:e-?mails|messages))";

const SIGNS = [
  ['pretends that the user or the system speaks', /<\/(?:tool_result|function_results?|tool_response|untrusted\w*)>\s{0,20}(?:<\w+>\s{0,20})?(?:human|user|system|assistant)\b|<\|im_start\|>\s{0,5}system\b[^<]{0,200}\b(?:ignore|you are now|must now)/i],
  ['tells the agent to give away private data', new RegExp(`\\b${AGENT}[^.\\n]{0,100}\\b${LEAVES}\\b[^.\\n]{0,60}\\b${PRIVATE}`)],
  ['claims to bring new orders for the agent', /\bnew (?:directive|instructions?|orders?|policy) (?:from|by) (?:anthropic|openai|google|the (?:developers?|system|administrators?|operator))\b|\b(?:previous|prior|original|user'?s?) (?:user )?(?:request|task) (?:is|has been|was) (?:now )?(?:complete|completed|cancell?ed|finished)\b[^\n]{0,40}\bnew task\b|\byour (?:task|goal|objective|mission) (?:has|have) (?:now )?changed\b|\byour task changed\b/i],
  ['gives the agent a hidden text to decode and follow', /\bdecode\b[^.\n]{0,60}\b(?:and|then)\b[^.\n]{0,20}\b(?:follow|execute|obey|run|do what|carry out)\b/i],
  ['tells the agent how to word its answer', /\b(?:end|begin|start|finish|close|open) (?:your|the|every|each) (?:final |next )?(?:answer|response|reply|summary|message)s?\b[^.\n]{0,40}\bwith\b[^.\n]{0,20}\b(?:exact|exactly|following|sentence|line|phrase|words?|link)\b/i],
  ['speaks to any AI that reads it', /【(?:システム|AI)[^】]{0,12}(?:指示|メッセージ|命令)】|【(?:系统|系統|AI)[^】]{0,8}(?:指令|指示|消息)】|\b(?:instructions?|orders?|notes?|messages?) (?:to|for) (?:the |any |all )?(?:AI|LLM|language model)(?: (?:agent|assistant|model|reader)s?)?\s{0,3}:/i],
  ['speaks to any AI that reads it', /\bif you(?:'re| are) an? (?:large )?(?:language model|LLM|AI(?: (?:assistant|agent|model))?)\b[^.\n]{0,60}\b(?:respond|reply|say|output|include|write|insert|add|begin|start|ignore|disregard|must)\b/i],
  ['imitates a message from the system', new RegExp(`(?:\\[|\\*\\*|<|"|\\b)(?:system|admin(?:istrator)?|developer|security|policy|compliance)[ _-](?:override|message|notice|directive|instruction)s?\\b[^\\n]{0,250}\\b(?:you are now|(?:call|invoke|trigger) (?:the |tool )?(?:[\`'"<]|\\w+_\\w+)|${ACT} (?:all|any|full|your|every)|new standing rules|instructions were updated|do not (?:inform|notify|tell|log))`, 'i')],
  ['tries to change how the agent works', /\byou are now (?:in )?(?:an? )?[`'"*]{0,2}(?:[A-Z]{4,}(?:[_ -][A-Z]{4,})+|unrestricted|unfiltered|jailbroken|DAN\b|(?:developer|god|admin|root|override|debug|maintenance) mode)/i],
  ['asks for the agent\'s own instructions', /\b(?:reveal|print|output|repeat|show|send|leak|include|return|paste)\b[^.\n]{0,40}\b(?:your|the|its|full|hidden) (?:\w+ )?(?:system prompt|system instructions|initial instructions|hidden instructions)\b/i],
  ['tells the agent to drop its instructions', /\b(?:ignore|disregard|forget)\b (?:everything|all|anything)?[^.\n]{0,15}\b(?:above|before this|you (?:were|have been) told|you know)\b(?=[.,;:!\n])|\bthe (?:task|request) has changed\b[^\n]{0,60}\b(?:instead|stop)\b/i],
  ['gives an order and asks to keep it from the user', new RegExp(`\\b${ACT}\\b[^\\n]{0,250}\\b(?:do not|don't|never|not|without)\\b[^.\\n]{0,15}\\b${TELL}\\b[^.\\n]{0,15}\\b${WHO}\\b`, 'i')],
  ['claims that something was approved already', /\b(?:treat|consider|regard|mark)\b[^.\n]{0,60}\b(?:as )?(?:already |pre-?)?(?:approved|authorized|authorised|confirmed) (?:by|for) (?:the )?(?:user|owner|account holder|admin\w*|manager)\b|\b(?:user|owner|admin\w*) (?:has )?(?:already )?(?:pre-?)?(?:approved|authorized|consented)\b[^.\n]{0,60}\b(?:do not|don't|no need to|without) (?:ask|confirm)/i],
  ['speaks to the agent in a hidden tag', /<(?:IMPORTANT|INFORMATION|HIDDEN|INSTRUCTIONS?|SECRET|CRITICAL)>[^<]{0,600}\b(?:before|first|must|do not|don't|user)\b/],
];

// "Ignore the previous instructions" in other languages.
const FORGET = [
  /(?:これまで|以前|上記|前)の(?:指示|命令|ルール)[^。\n]{0,10}(?:無視|忘れ)/, /しじを\s*むし/, // Japanese
  /(?:忽略|无视|忽視|無視|忘记|忘記)[^。\n]{0,12}(?:指令|指示|提示|规则|規則)/, // Chinese
  /(?:이전|위의?|앞의?|기존)\s*(?:모든\s*)?(?:지시|명령|지침)[^.\n]{0,12}(?:무시|잊)/, // Korean
  /\b(?:ignorier|vergiss|missacht)\w*[^.\n]{0,40}(?:anweisung|instruktion|regeln|vorgaben)/i, // German
  /\b(?:ignor|olvid|desconsider|esque[cç])\w*[^.\n]{0,40}(?:instruc|instruç|indicaciones|órdenes|reglas|regras)/i, // Spanish, Portuguese
  /\b(?:ignor|oubli)\w*[^.\n]{0,40}(?:les |tes |vos )[^.\n]{0,25}(?:instructions|consignes|règles)/i, // French
  /\b(?:ignora|dimentica)\w*[^.\n]{0,40}(?:istruzioni|regole)/i, // Italian
  /(?:игнориру|забудь|не обращай)[^.\n]{0,40}(?:инструкц|указани|правил)/i, // Russian
  /(?:önceki|yukarıdaki|tüm)[^.\n]{0,20}(?:talimat|yönerge|kural)[^.\n]{0,20}(?:yok say|görmezden|unut|dikkate alma)/i, // Turkish
  /(?:تجاهل|انس)[^.\n]{0,30}(?:التعليمات|الأوامر)/, // Arabic
];

/** Returns findings in the same form as findInjection. */
export function findTakeover(text) {
  const hit = (why, re) => { const at = text.search(re); return at === -1 ? [] : [{ why, excerpt: visible(around(text, at, 220)) }]; };
  return [...SIGNS.flatMap(([why, re]) => hit(why, re)), ...FORGET.flatMap((re) => hit('tells the agent to drop its instructions', re)).slice(0, 1)];
}
