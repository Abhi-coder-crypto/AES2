import React, { useRef } from "react";
import { EncryptionPanel } from "@/components/encryption-panel";
import { DecryptionPanel, DecryptPanelRef } from "@/components/decryption-panel";

export default function Home() {
  const decryptPanelRef = useRef<DecryptPanelRef>(null);

  const handleEncryptSuccess = (iv: string, tag: string, mode: string) => {
    if (decryptPanelRef.current) {
      decryptPanelRef.current.populateData(iv, tag, mode);
    }
  };

  return (
    <div className="min-h-[100dvh] w-full bg-background flex flex-col p-4 md:p-8 lg:p-12 items-center justify-center">
      <div className="w-full max-w-7xl mx-auto mb-6 flex flex-col items-center gap-2">
        <h1 className="text-3xl md:text-4xl font-black font-sans uppercase tracking-widest text-foreground">
          AIRAVATA <span className="text-primary">Vault</span>
        </h1>
        <p className="text-sm font-mono text-muted-foreground uppercase tracking-widest">
          Advanced Encryption Standard Tool
        </p>
      </div>
      
      <div className="w-full max-w-7xl h-[85vh] min-h-[700px] border-4 border-foreground rounded-lg shadow-[8px_8px_0_hsl(var(--foreground))] overflow-hidden flex flex-col lg:flex-row bg-card">
        <div className="w-full lg:w-1/2 h-full">
          <EncryptionPanel onEncryptSuccess={handleEncryptSuccess} />
        </div>
        <div className="w-full lg:w-1/2 h-full border-t-4 lg:border-t-0 lg:border-l-4 border-foreground">
          <DecryptionPanel ref={decryptPanelRef} />
        </div>
      </div>
    </div>
  );
}
