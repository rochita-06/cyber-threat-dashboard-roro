import { useState, useRef, useEffect } from 'react';
import { Bot, Send, User, Shield, Sparkles } from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';

interface Message {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: Date;
}

const quickQueries = [
  'What are the top threats today?',
  'Analyze IP 45.67.23.10',
  'Which sectors are most at risk?',
  'Show MITRE techniques for recent attacks',
  'What is the current threat level for BFSI?',
];

function generateResponse(query: string): string {
  const q = query.toLowerCase();

  if (q.includes('top threat') || q.includes('today')) {
    return `## 🔴 Top Threats Today\n\n**1. Ransomware Campaign targeting BFSI** — CRITICAL (87% probability)\n- Source IPs: 45.67.23.10, 78.12.33.90\n- MITRE: T1486 (Data Encrypted for Impact)\n\n**2. Brute Force Attack on Admin Portals** — CRITICAL\n- 342 failed login attempts from 12 unique IPs\n- Recommend: Enable account lockout, deploy MFA\n\n**3. C2 Communication Detected** — HIGH\n- Server communicating with known C2 at 78.12.33.90\n- Encrypted traffic on port 8080\n\n> 💡 *Recommend immediate review of firewall rules and endpoint monitoring.*`;
  }

  if (q.includes('45.67.23.10') || q.includes('analyze ip')) {
    return `## 🔍 IOC Analysis: 45.67.23.10\n\n| Source | Status | Score |\n|--------|--------|-------|\n| AlienVault OTX | 🔴 Malicious | 85/100 |\n| VirusTotal | 🔴 Malicious | 92/100 |\n| AbuseIPDB | 🔴 Malicious | 78/100 |\n| IPInfo | 🔴 Malicious | 71/100 |\n\n**Location:** Moscow, Russia (AS12345 EvilHost)\n**Categories:** Brute Force, Scanner, Botnet\n**First Seen:** 2026-03-20\n**Associated Attacks:** 4 brute force attempts on admin accounts\n\n> ⚠️ **Recommendation:** Block immediately at firewall. This IP is confirmed malicious by all 4 intelligence sources.`;
  }

  if (q.includes('sector') || q.includes('risk')) {
    return `## 📊 Sector Risk Assessment\n\n| Sector | Risk Score | Trend | Top Threat |\n|--------|-----------|-------|------------|\n| Banking/BFSI | 87/100 🔴 | ↑ Rising | Ransomware |\n| Government | 78/100 🟠 | ↑ Rising | DDoS/APT |\n| IT/Software | 72/100 🟠 | → Stable | Supply Chain |\n| Healthcare | 65/100 🟡 | ↑ Rising | Phishing |\n| Energy | 60/100 🟡 | → Stable | SCADA Attacks |\n\n> 💡 *BFSI sector shows highest vulnerability due to increased ransomware activity and phishing campaigns targeting banking credentials.*`;
  }

  if (q.includes('mitre') || q.includes('technique')) {
    return `## 🛡️ MITRE ATT&CK Techniques Detected\n\n**Initial Access:**\n- T1110 — Brute Force (detected 4x)\n- T1566 — Phishing (detected 2x)\n\n**Execution:**\n- T1204 — User Execution\n- T1059 — Command & Scripting\n\n**Persistence:**\n- T1021 — Remote Services\n\n**Exfiltration:**\n- T1048 — Exfiltration Over Alternative Protocol\n- T1573 — Encrypted Channel\n\n> 📌 *3 attack chains identified using these techniques. View Attack Mapping for full visualization.*`;
  }

  if (q.includes('bfsi') || q.includes('banking')) {
    return `## 🏦 BFSI Threat Level: CRITICAL\n\n**Current Risk Score:** 87/100\n**Active Threats:** 42\n**Predicted Attacks (next 72h):** Ransomware campaign (87% probability)\n\n**Key Indicators:**\n- 15 phishing domains registered targeting banking keywords\n- Dark web listings of Indian banking credentials increased 40%\n- Ransomware-as-a-Service operators discussing BFSI targets\n\n**Recommended Actions:**\n1. Deploy additional endpoint monitoring on all banking servers\n2. Update ransomware incident response playbook\n3. Conduct phishing simulation for employees\n4. Verify offline backup integrity`;
  }

  return `## 🤖 Analysis\n\nI analyzed your query: "${query}"\n\n**Current Platform Status:**\n- Active threats: 12\n- Critical alerts: 3\n- Feeds online: 5/6\n- Model confidence: 94.2%\n\nTry asking me about:\n- Specific IPs, domains, or file hashes\n- Sector risk assessments\n- MITRE ATT&CK techniques\n- Threat predictions and trends\n\n> 💡 *I can help you investigate IOCs, understand attack patterns, and get actionable recommendations.*`;
}

export default function AIChatbot() {
  const [messages, setMessages] = useState<Message[]>([
    {
      id: '0',
      role: 'assistant',
      content: '## 👋 Welcome to CTI Assistant\n\nI\'m your AI-powered threat intelligence assistant. I can help you:\n\n- **Investigate IOCs** — Analyze IPs, domains, and file hashes\n- **Assess risks** — Get sector-specific threat assessments\n- **Track threats** — View current alerts and predictions\n- **Get recommendations** — Actionable mitigation steps\n\nWhat would you like to know?',
      timestamp: new Date(),
    },
  ]);
  const [input, setInput] = useState('');
  const [typing, setTyping] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: 'smooth' });
  }, [messages]);

  const sendMessage = (text: string) => {
    if (!text.trim()) return;
    const userMsg: Message = { id: Date.now().toString(), role: 'user', content: text, timestamp: new Date() };
    setMessages(prev => [...prev, userMsg]);
    setInput('');
    setTyping(true);

    setTimeout(() => {
      const response = generateResponse(text);
      const botMsg: Message = { id: (Date.now() + 1).toString(), role: 'assistant', content: response, timestamp: new Date() };
      setMessages(prev => [...prev, botMsg]);
      setTyping(false);
    }, 800 + Math.random() * 1200);
  };

  // Simple markdown renderer
  const renderMarkdown = (text: string) => {
    const lines = text.split('\n');
    return lines.map((line, i) => {
      if (line.startsWith('## ')) return <h3 key={i} className="text-base font-bold mb-1">{line.slice(3)}</h3>;
      if (line.startsWith('**') && line.endsWith('**')) return <p key={i} className="font-semibold text-sm">{line.replace(/\*\*/g, '')}</p>;
      if (line.startsWith('- ')) return <p key={i} className="text-sm pl-3">• {renderInline(line.slice(2))}</p>;
      if (line.startsWith('> ')) return <blockquote key={i} className="border-l-2 border-primary pl-3 text-sm text-muted-foreground italic my-1">{renderInline(line.slice(2))}</blockquote>;
      if (line.startsWith('|')) {
        // Table rows - simplified
        const cells = line.split('|').filter(c => c.trim());
        if (cells.every(c => /^[-\s]+$/.test(c))) return null; // separator
        return (
          <div key={i} className="grid text-xs" style={{ gridTemplateColumns: `repeat(${cells.length}, 1fr)` }}>
            {cells.map((cell, j) => (
              <span key={j} className="border border-border px-2 py-1 bg-muted/30">{renderInline(cell.trim())}</span>
            ))}
          </div>
        );
      }
      if (line.trim() === '') return <div key={i} className="h-1" />;
      return <p key={i} className="text-sm">{renderInline(line)}</p>;
    });
  };

  const renderInline = (text: string) => {
    return text.replace(/\*\*(.*?)\*\*/g, '⟨b⟩$1⟨/b⟩').replace(/\*(.*?)\*/g, '⟨i⟩$1⟨/i⟩').split(/⟨\/?[bi]⟩/).map((part, i) => {
      const original = text;
      if (original.includes(`**${part}**`)) return <strong key={i}>{part}</strong>;
      if (original.includes(`*${part}*`) && !original.includes(`**${part}**`)) return <em key={i}>{part}</em>;
      return <span key={i}>{part}</span>;
    });
  };

  return (
    <div className="p-6 h-[calc(100vh-0px)] flex flex-col">
      <div className="mb-4">
        <h1 className="text-2xl font-bold text-foreground">AI Chatbot Assistant</h1>
        <p className="text-sm text-muted-foreground">Intelligent assistant for querying threat intelligence and recommendations</p>
      </div>

      <Card className="flex-1 flex flex-col overflow-hidden">
        <CardHeader className="border-b border-border py-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <div className="flex h-8 w-8 items-center justify-center rounded-full bg-intelligence/20">
              <Bot className="h-4 w-4 text-intelligence" />
            </div>
            CTI Assistant
            <Badge variant="secondary" className="text-[10px]">
              <Sparkles className="h-3 w-3 mr-1" /> AI Powered
            </Badge>
          </CardTitle>
        </CardHeader>

        <div ref={scrollRef} className="flex-1 overflow-y-auto p-4 space-y-4">
          {messages.map(msg => (
            <div key={msg.id} className={`flex gap-3 ${msg.role === 'user' ? 'flex-row-reverse' : ''}`}>
              <div className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-full ${
                msg.role === 'user' ? 'bg-primary/20' : 'bg-intelligence/20'
              }`}>
                {msg.role === 'user' ? <User className="h-4 w-4 text-primary" /> : <Bot className="h-4 w-4 text-intelligence" />}
              </div>
              <div className={`max-w-[75%] rounded-lg p-3 ${
                msg.role === 'user' ? 'bg-primary text-primary-foreground' : 'bg-muted/50 border border-border'
              }`}>
                {msg.role === 'user' ? (
                  <p className="text-sm">{msg.content}</p>
                ) : (
                  <div className="space-y-0.5">{renderMarkdown(msg.content)}</div>
                )}
                <p className={`text-[10px] mt-2 ${msg.role === 'user' ? 'text-primary-foreground/60' : 'text-muted-foreground'}`}>
                  {msg.timestamp.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}
                </p>
              </div>
            </div>
          ))}
          {typing && (
            <div className="flex gap-3">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-intelligence/20">
                <Bot className="h-4 w-4 text-intelligence" />
              </div>
              <div className="bg-muted/50 border border-border rounded-lg p-3">
                <div className="flex gap-1">
                  <span className="h-2 w-2 rounded-full bg-muted-foreground animate-bounce" style={{ animationDelay: '0ms' }} />
                  <span className="h-2 w-2 rounded-full bg-muted-foreground animate-bounce" style={{ animationDelay: '150ms' }} />
                  <span className="h-2 w-2 rounded-full bg-muted-foreground animate-bounce" style={{ animationDelay: '300ms' }} />
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Quick Queries */}
        <div className="border-t border-border px-4 pt-3 pb-1">
          <div className="flex gap-2 overflow-x-auto pb-2">
            {quickQueries.map(q => (
              <button
                key={q}
                onClick={() => sendMessage(q)}
                className="shrink-0 rounded-full border border-border px-3 py-1.5 text-xs text-muted-foreground hover:bg-muted/50 hover:text-foreground transition-colors"
              >
                {q}
              </button>
            ))}
          </div>
        </div>

        {/* Input */}
        <div className="border-t border-border p-4">
          <div className="flex gap-2">
            <Input
              value={input}
              onChange={e => setInput(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && !typing && sendMessage(input)}
              placeholder="Ask about threats, IOCs, or security recommendations..."
              disabled={typing}
            />
            <Button onClick={() => sendMessage(input)} disabled={!input.trim() || typing} size="icon">
              <Send className="h-4 w-4" />
            </Button>
          </div>
        </div>
      </Card>
    </div>
  );
}
