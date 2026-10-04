export const types = ['MESSAGE','URL','IMAGE','QR_CODE','PAYMENT'];
export function assess(type, content) {
  const signals = [], technicalDetails = {};
  let score = 0;
  const add = (title, description, points, severity='WARNING') => { score += points; signals.push({title,description,severity}); };
  const text = content.toLowerCase();
  const urlCheck = raw => {
    let u;
    try { u = new URL(/^[a-z]+:\/\//i.test(raw) ? raw : `https://${raw}`); } catch { throw new Error('Enter a valid website URL.'); }
    if (!['http:','https:'].includes(u.protocol) || !u.hostname.includes('.')) throw new Error('Enter a valid HTTP or HTTPS website URL.');
    technicalDetails.Host = u.hostname; technicalDetails.Protocol = u.protocol;
    if (u.protocol === 'http:') add('Unencrypted URL','HTTP exposes traffic in transit; this alone does not prove fraud.',15);
    if (/^\d+\.\d+\.\d+\.\d+$/.test(u.hostname)) add('IP address link','A numeric host can obscure the organization behind a link.',25);
    if (u.username || u.password) add('Misleading URL credentials','Text before @ can disguise the actual destination.',40,'CRITICAL');
    if (u.hostname.includes('xn--')) add('Encoded domain','Verify this internationalized domain carefully for lookalike spelling.',20);
    if (['bit.ly','tinyurl.com','t.co','shorturl.at'].includes(u.hostname)) add('Shortened destination','The final destination is hidden. This scanner does not follow redirects.',15);
    if (/(?:login|verify|kyc|refund|reward)/.test(u.hostname)) add('Sensitive-action wording in domain','Check the exact domain independently before entering credentials.',25);
    if (u.hostname.split('.').length > 4) add('Deeply nested domain','Read the actual registered domain carefully.',15);
    if (/\.apk(?:$|\?)/i.test(raw)) add('Android installation file','Unrequested APK downloads can install malicious software.',40,'CRITICAL');
  };
  if (type === 'URL' || (type === 'QR_CODE' && /^https?:/i.test(content))) urlCheck(content);
  else if (type === 'PAYMENT' || (type === 'QR_CODE' && /^upi:/i.test(content))) {
    let pa = content;
    if (/^upi:/i.test(content)) {
      const u = new URL(content);
      if (u.protocol !== 'upi:' || u.hostname !== 'pay') throw new Error('Enter a UPI pay URI or payment address.');
      pa = u.searchParams.get('pa') || '';
      technicalDetails.Payee = u.searchParams.get('pn') || 'Not specified';
      technicalDetails.Amount = u.searchParams.get('am') || 'User entered';
    }
    if (!/^[\w.\-]{2,256}@[a-zA-Z][a-zA-Z0-9.\-]{1,64}$/.test(pa)) throw new Error('Enter a valid UPI address such as merchant@bank, or a upi://pay URI.');
    technicalDetails['UPI address'] = pa;
    if (/(refund|support|helpdesk|lottery|reward|cashback)/i.test(pa.split('@')[0])) add('Refund or support payment handle','A display name does not verify identity. Confirm this payee independently.',35);
    signals.push({title:'Payment identity is unverified',description:'A valid UPI format cannot establish the account owner or whether a payment is legitimate.',severity:'INFO'});
  } else {
    if (/\b(urgent|immediately|last warning|final notice|expire today|within 24 hours)\b/.test(text)) add('Time pressure','The message pushes a quick decision before independent verification.',20);
    const credentialRequest = /\b(share|send|enter|provide|tell|confirm|verify)\b.{0,65}\b(otp|pin|password|cvv)\b/.test(text);
    const protective = /\b(never|do not|don't)\s+(?:\w+\s+){0,3}(share|send|enter|provide|tell)\b/.test(text);
    if (credentialRequest && !protective) add('Sensitive credential request','Requests for OTPs, PINs, passwords or CVV can enable account theft.',50,'CRITICAL');
    if (/\b(lottery|lucky draw|prize|winner|won)\b/.test(text) && /\b(claim|pay|fee|click|send|deposit)\b/.test(text)) add('Prize with required action','Unexpected winnings followed by a fee or action request are a scam pattern.',35,'CRITICAL');
    if (/\b(blocked|suspended|disconnected|arrest)\b/.test(text) && /\b(pay|click|call|verify|kyc|account)\b/.test(text)) add('Threat of loss or authority','The message combines a threat with a demand for action.',30,'CRITICAL');
    if (/\b(pay|deposit|transfer)\b.{0,55}\b(refund|receive|prize|job|fee)\b|\b(refund|job)\b.{0,55}\b(pay|deposit|fee)\b/.test(text)) add('Advance payment request','Verify any demand for money to receive a refund, prize or job.',35,'CRITICAL');
    for (const link of content.match(/https?:\/\/[^\s<>]+/g) || []) { try { urlCheck(link.replace(/[),.!]+$/,'')); } catch { add('Malformed link','The embedded destination could not be parsed.',10); } }
    if (/\.apk\b/.test(text) && !technicalDetails.Host) add('APK installation request','Verify software through an official store.',35,'CRITICAL');
  }
  score = Math.min(score,100);
  return {scanType:type,riskScore:score,riskLevel:score>=70?'HIGH_RISK':score>=30?'SUSPICIOUS':'LOW',signals,technicalDetails,explanation:score?'Detected patterns need independent verification. The score summarizes heuristic signals; it is not a calibrated probability.':'No configured risk signals were detected. This does not verify the sender, destination or payment recipient.',recommendations:score>=30?['Pause before clicking, downloading or paying.','Verify the request using an independently obtained official contact.','Keep OTPs, UPI PINs and passwords private.']:['Check the sender and destination independently.','A low score is not a guarantee of safety.'],analysisEngine:'Local rule assessment',assessed:true};
}
export function normalizeAI(raw,type) {
  if (!raw || typeof raw.assessed !== 'boolean') throw new Error('Incomplete AI assessment');
  if (!raw.assessed) return {scanType:type,assessed:false,riskScore:null,riskLevel:'UNABLE',signals:[],explanation:String(raw.explanation||'Insufficient evidence.'),recommendations:['Try a clearer image or provide more context.'],technicalDetails:{},analysisEngine:'Gemini AI'};
  if (!Number.isInteger(raw.riskScore) || raw.riskScore<0 || raw.riskScore>100 || !Array.isArray(raw.signals) || !Array.isArray(raw.recommendations) || typeof raw.explanation !== 'string') throw new Error('Invalid AI response');
  return {scanType:type,assessed:true,riskScore:raw.riskScore,riskLevel:raw.riskScore>=70?'HIGH_RISK':raw.riskScore>=30?'SUSPICIOUS':'LOW',signals:raw.signals.slice(0,12).map(s=>({title:String(s.title||'Signal').slice(0,200),description:String(s.description||'').slice(0,1500),severity:['CRITICAL','WARNING','INFO'].includes(s.severity)?s.severity:'WARNING'})),recommendations:raw.recommendations.slice(0,8).map(String),explanation:raw.explanation.slice(0,4000),technicalDetails:{},analysisEngine:'Gemini AI'};
}
