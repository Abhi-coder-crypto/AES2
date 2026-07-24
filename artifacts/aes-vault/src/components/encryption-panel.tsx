import React from "react";
import { Copy, Lock, KeyRound } from "lucide-react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import * as z from "zod";

import { useEncrypt, useGenerateKey, useGenerateIv, EncryptInputMode, EncryptInputKeyFormat, EncryptInputIvFormat, EncryptInputOutputFormat, EncryptInputKeySize, EncryptInputTagLength } from "@workspace/api-client-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { useToast } from "@/hooks/use-toast";
import { Label } from "@/components/ui/label";
import { Checkbox } from "@/components/ui/checkbox";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { fpEncode, type FpEncodeMode } from "@/lib/fp-encode";

const encryptSchema = z.object({
  plaintext: z.string().min(1, "Plaintext is required"),
  key: z.string().min(1, "Key is required"),
  keyFormat: z.nativeEnum(EncryptInputKeyFormat),
  mode: z.nativeEnum(EncryptInputMode),
  keySize: z.coerce.number().pipe(z.nativeEnum(EncryptInputKeySize)),
  iv: z.string().optional(),
  ivFormat: z.nativeEnum(EncryptInputIvFormat),
  tagLength: z.coerce.number().pipe(z.nativeEnum(EncryptInputTagLength)).optional(),
  outputFormat: z.nativeEnum(EncryptInputOutputFormat),
});

type EncryptFormValues = z.infer<typeof encryptSchema>;

interface EncryptionPanelProps {
  onEncryptSuccess: (iv: string, tag: string, mode: string) => void;
}

export function EncryptionPanel({ onEncryptSuccess }: EncryptionPanelProps) {
  const { toast } = useToast();
  const [output, setOutput] = React.useState<{ ciphertext: string; tag?: string | null }>({ ciphertext: "" });
  const [fpEnabled, setFpEnabled] = React.useState(false);
  const [fpMode, setFpMode] = React.useState<FpEncodeMode>("alphanumeric");

  const encryptMutation = useEncrypt();
  const generateKeyMutation = useGenerateKey();
  const generateIvMutation = useGenerateIv();

  const form = useForm<EncryptFormValues>({
    resolver: zodResolver(encryptSchema),
    defaultValues: {
      plaintext: "",
      key: "",
      keyFormat: "hex",
      mode: "GCM",
      keySize: 256,
      iv: "",
      ivFormat: "hex",
      tagLength: 128,
      outputFormat: "base64",
    },
  });

  const mode = form.watch("mode");
  const isECB = mode === "ECB";
  const isGCM = mode === "GCM";

  const keyValue = form.watch("key");
  const keyFormat = form.watch("keyFormat");

  // Auto-detect key size (in bits) from the key string + format, and sync the dropdown
  const detectedKeySize = React.useMemo((): 128 | 192 | 256 | null => {
    if (!keyValue) return null;
    let bytes: number;
    if (keyFormat === "hex") {
      bytes = keyValue.replace(/\s/g, "").length / 2;
    } else if (keyFormat === "base64") {
      const clean = keyValue.replace(/[^A-Za-z0-9+/]/g, "");
      bytes = Math.floor(clean.length * 3 / 4);
    } else {
      bytes = new TextEncoder().encode(keyValue).length;
    }
    if (bytes === 16) return 128;
    if (bytes === 24) return 192;
    if (bytes === 32) return 256;
    return null;
  }, [keyValue, keyFormat]);

  React.useEffect(() => {
    if (detectedKeySize !== null) {
      form.setValue("keySize", detectedKeySize, { shouldValidate: false });
    }
  }, [detectedKeySize, form]);

  const handleGenerateKey = (e: React.MouseEvent) => {
    e.preventDefault();
    const keySize = form.getValues("keySize");
    const keyFormat = form.getValues("keyFormat");
    generateKeyMutation.mutate(
      { data: { keySize, format: keyFormat } },
      {
        onSuccess: (data) => {
          form.setValue("key", data.key);
          toast({ title: "Key Generated", description: `Generated ${keySize}-bit key in ${keyFormat} format.` });
        },
        onError: (err) => {
          toast({ title: "Error generating key", description: err.error?.error || "Unknown error", variant: "destructive" });
        }
      }
    );
  };

  const handleGenerateIv = (e: React.MouseEvent) => {
    e.preventDefault();
    const modeVal = form.getValues("mode");
    const ivFormat = form.getValues("ivFormat");
    generateIvMutation.mutate(
      { data: { mode: modeVal, format: ivFormat } },
      {
        onSuccess: (data) => {
          form.setValue("iv", data.iv);
          toast({ title: "IV Generated", description: `Generated IV for ${modeVal} in ${ivFormat} format.` });
        },
        onError: (err) => {
          toast({ title: "Error generating IV", description: err.error?.error || "Unknown error", variant: "destructive" });
        }
      }
    );
  };

  const onSubmit = (values: EncryptFormValues) => {
    setOutput({ ciphertext: "" });
    encryptMutation.mutate(
      {
        data: {
          ...values,
          iv: isECB ? undefined : values.iv,
        }
      },
      {
        onSuccess: (data) => {
          setOutput({ ciphertext: data.ciphertext, tag: data.tag });
          toast({ title: "Encryption Successful", description: "Data successfully encrypted." });
          if (data.iv || data.tag) {
            onEncryptSuccess(data.iv || "", data.tag || "", values.mode);
          }
        },
        onError: (err) => {
          toast({ title: "Encryption Failed", description: err.data?.error || err.message || "Unknown error", variant: "destructive" });
        }
      }
    );
  };

  // Apply format-preserving encoding to the ciphertext portion of the output
  const encodedCiphertext = React.useMemo(() => {
    if (!output.ciphertext) return "";
    if (!fpEnabled) return output.ciphertext;
    return fpEncode(output.ciphertext, keyValue, keyFormat, fpMode);
  }, [output.ciphertext, fpEnabled, fpMode, keyValue, keyFormat]);

  // Combined display: for GCM, append raw tag after encoded ciphertext
  const combinedOutput = React.useMemo(() => {
    if (!encodedCiphertext) return "";
    if (isGCM && output.tag) return encodedCiphertext + output.tag;
    return encodedCiphertext;
  }, [encodedCiphertext, output.tag, isGCM]);

  const handleCopy = () => {
    if (!combinedOutput) return;
    navigator.clipboard.writeText(combinedOutput);
    toast({ title: "Copied to clipboard" });
  };

  return (
    <div className="flex flex-col h-full bg-card border-r-2 border-border p-6 sm:p-8 overflow-y-auto">
      <div className="flex items-center gap-3 mb-6 pb-4 border-b-2 border-border">
        <div className="p-2 bg-primary/10 rounded">
          <Lock className="w-5 h-5 text-primary" />
        </div>
        <h2 className="text-xl font-bold tracking-tight uppercase">AES Encryption</h2>
      </div>

      <Form {...form}>
        <form onSubmit={form.handleSubmit(onSubmit)} className="space-y-6">
          <FormField
            control={form.control}
            name="plaintext"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Plain Text</FormLabel>
                <FormControl>
                  <Textarea
                    placeholder="Enter data to encrypt..."
                    className="h-24 resize-none"
                    {...field}
                  />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />

          <div className="space-y-3 p-4 bg-muted/40 border-2 border-muted rounded">
            <FormField
              control={form.control}
              name="key"
              render={({ field }) => (
                <FormItem>
                  <div className="flex items-center justify-between">
                    <FormLabel>Secret Key</FormLabel>
                  </div>
                  <div className="flex gap-2">
                    <FormControl>
                      <Input placeholder="Enter key..." {...field} />
                    </FormControl>
                    <Button type="button" variant="outline" onClick={handleGenerateKey} disabled={generateKeyMutation.isPending}>
                      Generate
                    </Button>
                  </div>
                  <FormMessage />
                </FormItem>
              )}
            />
            <div className="flex flex-col gap-2">
              <div className="flex flex-col sm:flex-row gap-4">
                <FormField
                  control={form.control}
                  name="keyFormat"
                  render={({ field }) => (
                    <FormItem className="flex-1">
                      <FormLabel className="text-xs text-muted-foreground">Key Format</FormLabel>
                      <FormControl>
                        <Tabs value={field.value} onValueChange={field.onChange} className="w-full">
                          <TabsList className="w-full grid grid-cols-3">
                            <TabsTrigger value="plaintext">Plain</TabsTrigger>
                            <TabsTrigger value="base64">B64</TabsTrigger>
                            <TabsTrigger value="hex">Hex</TabsTrigger>
                          </TabsList>
                        </Tabs>
                      </FormControl>
                    </FormItem>
                  )}
                />
                <FormField
                  control={form.control}
                  name="keySize"
                  render={({ field }) => (
                    <FormItem className="w-36">
                      <FormLabel className="text-xs text-muted-foreground">Key Size in Bits</FormLabel>
                      <Select value={String(field.value)} onValueChange={field.onChange}>
                        <FormControl>
                          <SelectTrigger><SelectValue placeholder="Size" /></SelectTrigger>
                        </FormControl>
                        <SelectContent>
                          <SelectItem value="128">128</SelectItem>
                          <SelectItem value="192">192</SelectItem>
                          <SelectItem value="256">256</SelectItem>
                        </SelectContent>
                      </Select>
                    </FormItem>
                  )}
                />
              </div>
              {keyValue && (
                <p className={`text-xs font-mono ${detectedKeySize ? "text-green-600 dark:text-green-400" : "text-destructive"}`}>
                  {detectedKeySize
                    ? `✓ ${detectedKeySize}-bit key detected — Key Size set automatically`
                    : "⚠ Key length doesn't match 128 / 192 / 256 bits — check key & format"}
                </p>
              )}
            </div>
          </div>

          <FormField
            control={form.control}
            name="mode"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Cipher Mode</FormLabel>
                <Select value={field.value} onValueChange={field.onChange}>
                  <FormControl>
                    <SelectTrigger><SelectValue placeholder="Mode" /></SelectTrigger>
                  </FormControl>
                  <SelectContent>
                    <SelectItem value="ECB">ECB (Electronic Codebook)</SelectItem>
                    <SelectItem value="CBC">CBC (Cipher Block Chaining)</SelectItem>
                    <SelectItem value="CTR">CTR (Counter)</SelectItem>
                    <SelectItem value="GCM">GCM (Galois/Counter Mode)</SelectItem>
                  </SelectContent>
                </Select>
                <FormMessage />
              </FormItem>
            )}
          />

          {isECB ? (
            <Alert variant="warning" className="animate-in fade-in">
              <AlertTitle>⚠ Security Warning</AlertTitle>
              <AlertDescription>
                ECB mode can leak data patterns and does not use an IV. Use GCM for authenticated cryptography.
              </AlertDescription>
            </Alert>
          ) : (
            <div className="space-y-3 p-4 bg-muted/40 border-2 border-muted rounded animate-in fade-in">
              <FormField
                control={form.control}
                name="iv"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>Initialization Vector (IV)</FormLabel>
                    <div className="flex gap-2">
                      <FormControl>
                        <Input placeholder="Enter IV..." {...field} value={field.value || ""} />
                      </FormControl>
                      <Button type="button" variant="outline" onClick={handleGenerateIv} disabled={generateIvMutation.isPending}>
                        Generate
                      </Button>
                    </div>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <FormField
                control={form.control}
                name="ivFormat"
                render={({ field }) => (
                  <FormItem>
                    <FormControl>
                      <Tabs value={field.value} onValueChange={field.onChange} className="w-full">
                        <TabsList className="w-full grid grid-cols-3">
                          <TabsTrigger value="plaintext">Plain</TabsTrigger>
                          <TabsTrigger value="base64">B64</TabsTrigger>
                          <TabsTrigger value="hex">Hex</TabsTrigger>
                        </TabsList>
                      </Tabs>
                    </FormControl>
                  </FormItem>
                )}
              />
            </div>
          )}

          {isGCM && (
            <FormField
              control={form.control}
              name="tagLength"
              render={({ field }) => (
                <FormItem className="animate-in fade-in slide-in-from-top-2">
                  <FormLabel>Tag Length (bits)</FormLabel>
                  <Select value={String(field.value)} onValueChange={field.onChange}>
                    <FormControl>
                      <SelectTrigger><SelectValue placeholder="Length" /></SelectTrigger>
                    </FormControl>
                    <SelectContent>
                      <SelectItem value="128">128</SelectItem>
                      <SelectItem value="120">120</SelectItem>
                      <SelectItem value="112">112</SelectItem>
                      <SelectItem value="104">104</SelectItem>
                      <SelectItem value="96">96</SelectItem>
                    </SelectContent>
                  </Select>
                  <FormMessage />
                </FormItem>
              )}
            />
          )}

          <FormField
            control={form.control}
            name="outputFormat"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Output Format</FormLabel>
                <FormControl>
                  <Tabs value={field.value} onValueChange={field.onChange} className="w-full">
                    <TabsList className="w-full grid grid-cols-2">
                      <TabsTrigger value="base64">Base64</TabsTrigger>
                      <TabsTrigger value="hex">Hex</TabsTrigger>
                    </TabsList>
                  </Tabs>
                </FormControl>
              </FormItem>
            )}
          />

          <Button type="submit" className="w-full h-12 text-lg" disabled={encryptMutation.isPending}>
            {encryptMutation.isPending ? "Encrypting..." : "Encrypt"}
          </Button>
        </form>
      </Form>

      <div className="mt-8 pt-6 border-t-2 border-border space-y-4">
        {/* Format-Preserving Encoding toggle */}
        <div className="p-3 bg-muted/40 border-2 border-muted rounded space-y-3">
          <div className="flex items-center gap-2">
            <Checkbox
              id="fp-encode"
              checked={fpEnabled}
              onCheckedChange={(v) => setFpEnabled(!!v)}
            />
            <label htmlFor="fp-encode" className="text-sm font-medium cursor-pointer select-none">
              Format-Preserving Encode Output
            </label>
          </div>
          {fpEnabled && (
            <RadioGroup
              value={fpMode}
              onValueChange={(v) => setFpMode(v as FpEncodeMode)}
              className="flex gap-6 pl-6"
            >
              <div className="flex items-center gap-2">
                <RadioGroupItem value="alphanumeric" id="fp-alpha" />
                <label htmlFor="fp-alpha" className="text-xs cursor-pointer">
                  Alphanumeric <span className="text-muted-foreground">(any char → any letter/digit)</span>
                </label>
              </div>
              <div className="flex items-center gap-2">
                <RadioGroupItem value="type-preserving" id="fp-type" />
                <label htmlFor="fp-type" className="text-xs cursor-pointer">
                  Type-Preserving <span className="text-muted-foreground">(digits stay digits, letters stay letters)</span>
                </label>
              </div>
            </RadioGroup>
          )}
        </div>

        <div className="flex items-center justify-between">
          <Label className="text-sm">
            Output
            {isGCM && output.tag && (
              <span className="ml-2 text-xs text-muted-foreground font-normal">
                ({fpEnabled ? "encoded ciphertext" : "ciphertext"} + auth tag)
              </span>
            )}
            {fpEnabled && (
              <span className="ml-2 text-xs text-primary font-normal">· FP encoded</span>
            )}
          </Label>
          <Button variant="ghost" size="sm" onClick={handleCopy} disabled={!combinedOutput}>
            <Copy className="w-4 h-4 mr-2" /> Copy
          </Button>
        </div>

        <div className="relative">
          <Textarea
            readOnly
            value={combinedOutput}
            placeholder="Ciphertext will appear here..."
            className="h-28 font-mono bg-muted/30 focus-visible:ring-0"
          />
        </div>

        {isGCM && output.tag && (
          <div className="space-y-2 p-3 bg-muted/20 border border-muted rounded text-xs">
            <p className="text-muted-foreground font-semibold uppercase tracking-wide">Breakdown</p>
            <div className="space-y-1">
              <p className="text-muted-foreground">
                Ciphertext{fpEnabled && <span className="ml-1 text-primary">(FP encoded)</span>}
              </p>
              <p className="font-mono break-all">{encodedCiphertext}</p>
            </div>
            <div className="space-y-1">
              <p className="text-muted-foreground">Auth Tag <span className="text-muted-foreground/60">(raw — paste into decrypt panel)</span></p>
              <p className="font-mono break-all">{output.tag}</p>
            </div>
            {fpEnabled && (
              <div className="space-y-1 pt-1 border-t border-muted">
                <p className="text-muted-foreground">Raw Ciphertext <span className="text-muted-foreground/60">(before encoding)</span></p>
                <p className="font-mono break-all text-muted-foreground">{output.ciphertext}</p>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
