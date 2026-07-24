import React, { forwardRef, useImperativeHandle } from "react";
import { Copy, KeyRound, Unlock } from "lucide-react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import * as z from "zod";

import { useDecrypt, DecryptInputMode, DecryptInputKeyFormat, DecryptInputIvFormat, DecryptInputInputFormat, DecryptInputOutputFormat, DecryptInputKeySize, DecryptInputTagLength } from "@workspace/api-client-react";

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
import { fpDecode, type FpEncodeMode } from "@/lib/fp-encode";

const decryptSchema = z.object({
  ciphertext: z.string().min(1, "Ciphertext is required"),
  inputFormat: z.nativeEnum(DecryptInputInputFormat),
  key: z.string().min(1, "Key is required"),
  keyFormat: z.nativeEnum(DecryptInputKeyFormat),
  mode: z.nativeEnum(DecryptInputMode),
  keySize: z.coerce.number().pipe(z.nativeEnum(DecryptInputKeySize)),
  iv: z.string().optional(),
  ivFormat: z.nativeEnum(DecryptInputIvFormat),
  tag: z.string().optional(),
  tagLength: z.coerce.number().pipe(z.nativeEnum(DecryptInputTagLength)).optional(),
  outputFormat: z.nativeEnum(DecryptInputOutputFormat),
});

type DecryptFormValues = z.infer<typeof decryptSchema>;

export interface DecryptPanelRef {
  populateData: (iv: string, tag: string, mode: string) => void;
}

export const DecryptionPanel = forwardRef<DecryptPanelRef, {}>((props, ref) => {
  const { toast } = useToast();
  const [plaintext, setPlaintext] = React.useState("");
  const [fpEnabled, setFpEnabled] = React.useState(false);
  const [fpMode, setFpMode] = React.useState<FpEncodeMode>("alphanumeric");

  const decryptMutation = useDecrypt();

  const form = useForm<DecryptFormValues>({
    resolver: zodResolver(decryptSchema),
    defaultValues: {
      ciphertext: "",
      inputFormat: "base64",
      key: "",
      keyFormat: "hex",
      mode: "GCM",
      keySize: 256,
      iv: "",
      ivFormat: "hex",
      tag: "",
      tagLength: 128,
      outputFormat: "plaintext",
    },
  });

  useImperativeHandle(ref, () => ({
    populateData: (iv: string, tag: string, mode: string) => {
      form.setValue("iv", iv);
      form.setValue("tag", tag);
      form.setValue("mode", mode as DecryptInputMode);
      toast({ title: "Auto-populated IV & Tag", description: "Values copied from encryption panel." });
    }
  }));

  const mode = form.watch("mode");
  const isECB = mode === "ECB";
  const isGCM = mode === "GCM";

  const keyValue = form.watch("key");
  const keyFormat = form.watch("keyFormat");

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

  const onSubmit = (values: DecryptFormValues) => {
    setPlaintext("");

    // If FP encoding was used during encryption, decode the ciphertext first
    let ciphertext = values.ciphertext;
    if (fpEnabled) {
      try {
        ciphertext = fpDecode(values.ciphertext, values.key, values.keyFormat, fpMode);
      } catch {
        toast({ title: "FP Decode Failed", description: "Could not decode ciphertext. Make sure encoding mode matches what was used during encryption.", variant: "destructive" });
        return;
      }
    }

    decryptMutation.mutate(
      {
        data: {
          ...values,
          ciphertext,
          iv: isECB ? undefined : values.iv,
          tag: isGCM ? values.tag : undefined,
        }
      },
      {
        onSuccess: (data) => {
          setPlaintext(data.plaintext);
          toast({ title: "Decryption Successful", description: "Data successfully decrypted." });
        },
        onError: (err) => {
          toast({ title: "Decryption Failed", description: err.data?.error || err.message || "Unknown error", variant: "destructive" });
        }
      }
    );
  };

  const handleCopy = () => {
    if (!plaintext) return;
    navigator.clipboard.writeText(plaintext);
    toast({ title: "Copied to clipboard" });
  };

  return (
    <div className="flex flex-col h-full bg-card p-6 sm:p-8 overflow-y-auto">
      <div className="flex items-center gap-3 mb-6 pb-4 border-b-2 border-border">
        <div className="p-2 bg-secondary rounded">
          <Unlock className="w-5 h-5 text-secondary-foreground" />
        </div>
        <h2 className="text-xl font-bold tracking-tight uppercase">AES Decryption</h2>
      </div>

      <Form {...form}>
        <form onSubmit={form.handleSubmit(onSubmit)} className="space-y-6">

          {/* Format-Preserving Decode toggle */}
          <div className="p-3 bg-muted/40 border-2 border-muted rounded space-y-3">
            <div className="flex items-center gap-2">
              <Checkbox
                id="fp-decode"
                checked={fpEnabled}
                onCheckedChange={(v) => setFpEnabled(!!v)}
              />
              <label htmlFor="fp-decode" className="text-sm font-medium cursor-pointer select-none">
                Format-Preserving Decode Input
              </label>
            </div>
            {fpEnabled && (
              <>
                <RadioGroup
                  value={fpMode}
                  onValueChange={(v) => setFpMode(v as FpEncodeMode)}
                  className="flex gap-6 pl-6"
                >
                  <div className="flex items-center gap-2">
                    <RadioGroupItem value="alphanumeric" id="fpd-alpha" />
                    <label htmlFor="fpd-alpha" className="text-xs cursor-pointer">
                      Alphanumeric
                    </label>
                  </div>
                  <div className="flex items-center gap-2">
                    <RadioGroupItem value="type-preserving" id="fpd-type" />
                    <label htmlFor="fpd-type" className="text-xs cursor-pointer">
                      Type-Preserving
                    </label>
                  </div>
                </RadioGroup>
                <p className="text-xs text-muted-foreground pl-6">
                  Paste the FP-encoded ciphertext below. Auth tag must be pasted raw (unencoded) in its own field.
                </p>
              </>
            )}
          </div>

          <div className="space-y-3">
            <FormField
              control={form.control}
              name="ciphertext"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>
                    Ciphertext
                    {fpEnabled && <span className="ml-2 text-xs text-primary font-normal">(FP-encoded — will be decoded before AES)</span>}
                  </FormLabel>
                  <FormControl>
                    <Textarea
                      placeholder="Enter ciphertext to decrypt..."
                      className="h-24 resize-none"
                      {...field}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <FormField
              control={form.control}
              name="inputFormat"
              render={({ field }) => (
                <FormItem>
                  <FormControl>
                    <Tabs value={field.value} onValueChange={field.onChange} className="w-full">
                      <TabsList className="w-full grid grid-cols-2">
                        <TabsTrigger value="base64">Base64 Input</TabsTrigger>
                        <TabsTrigger value="hex">Hex Input</TabsTrigger>
                      </TabsList>
                    </Tabs>
                  </FormControl>
                </FormItem>
              )}
            />
          </div>

          <div className="space-y-3 p-4 bg-muted/40 border-2 border-muted rounded">
            <FormField
              control={form.control}
              name="key"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>Secret Key</FormLabel>
                  <FormControl>
                    <Input placeholder="Enter key..." {...field} />
                  </FormControl>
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
                ECB mode does not use an IV. Ensure you know what you're doing.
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
                    <FormControl>
                      <Input placeholder="Enter IV..." {...field} value={field.value || ""} />
                    </FormControl>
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
            <div className="space-y-4 p-4 bg-muted/40 border-2 border-muted rounded animate-in fade-in slide-in-from-top-2">
              <FormField
                control={form.control}
                name="tag"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>GCM Auth Tag</FormLabel>
                    <FormControl>
                      <Input placeholder="Enter tag..." {...field} value={field.value || ""} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <FormField
                control={form.control}
                name="tagLength"
                render={({ field }) => (
                  <FormItem>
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
            </div>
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
                      <TabsTrigger value="plaintext">Plaintext</TabsTrigger>
                      <TabsTrigger value="base64">Base64</TabsTrigger>
                    </TabsList>
                  </Tabs>
                </FormControl>
              </FormItem>
            )}
          />

          <Button type="submit" variant="secondary" className="w-full h-12 text-lg" disabled={decryptMutation.isPending}>
            {decryptMutation.isPending ? "Decrypting..." : "Decrypt"}
          </Button>
        </form>
      </Form>

      <div className="mt-8 pt-6 border-t-2 border-border space-y-4">
        <div className="flex items-center justify-between">
          <Label className="text-sm">Output</Label>
          <Button variant="ghost" size="sm" onClick={handleCopy} disabled={!plaintext}>
            <Copy className="w-4 h-4 mr-2" /> Copy
          </Button>
        </div>
        
        <Textarea
          readOnly
          value={plaintext}
          placeholder="Plaintext will appear here..."
          className="h-28 font-mono bg-muted/30 focus-visible:ring-0"
        />
      </div>
    </div>
  );
});

DecryptionPanel.displayName = "DecryptionPanel";
