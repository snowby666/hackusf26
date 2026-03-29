"use client";

import { useState, useCallback, useRef } from "react";
import { useRouter } from "next/navigation";
import { Upload, Loader2, AlertTriangle, Lock, X, Archive, ArrowRight, Eye, EyeOff } from "lucide-react";

const ARCHIVE_EXTENSIONS = [".zip", ".rar", ".7z", ".gz", ".tar", ".tar.gz", ".tgz", ".bz2"];

function isArchive(name: string): boolean {
  const lower = name.toLowerCase();
  return ARCHIVE_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function FileUpload() {
  const [isDragging, setIsDragging] = useState(false);
  const [isUploading, setIsUploading] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [archivePassword, setArchivePassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const router = useRouter();

  const submitFile = useCallback(async (file: File, password?: string) => {
    setIsUploading(true);
    setError(null);
    try {
      const formData = new FormData();
      formData.append("file", file);
      formData.append("priority", "normal");
      if (password) formData.append("archive_password", password);
      const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8080/api/v1";
      const res = await fetch(`${apiUrl}/analyze`, { method: "POST", body: formData });
      if (!res.ok) throw new Error(`Upload failed: ${res.status}`);
      const data = await res.json();
      router.push(`/cases/${data.case_id}/live`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
      setIsUploading(false);
    }
  }, [router]);

  const handleFile = useCallback((file: File) => {
    if (file.size > 50 * 1024 * 1024) { setError("File too large (max 50MB)"); return; }
    setError(null);
    setArchivePassword("");
    setSelectedFile(file);
    if (!isArchive(file.name)) submitFile(file);
  }, [submitFile]);

  const clearSelection = () => {
    setSelectedFile(null);
    setArchivePassword("");
    setError(null);
    if (inputRef.current) inputRef.current.value = "";
  };

  const onDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files[0];
    if (file) handleFile(file);
  }, [handleFile]);

  const showPasswordPrompt = selectedFile && isArchive(selectedFile.name) && !isUploading;

  return (
    <div
      onDrop={onDrop}
      onDragOver={(e) => { e.preventDefault(); setIsDragging(true); }}
      onDragLeave={() => setIsDragging(false)}
      onClick={() => !showPasswordPrompt && !isUploading && inputRef.current?.click()}
      className={`relative flex min-h-[160px] flex-col items-center justify-center rounded-lg border border-dashed transition-colors ${
        isDragging
          ? "border-[var(--accent)] bg-[var(--accent-dim)] cursor-pointer"
          : showPasswordPrompt
            ? "border-[var(--border-default)] bg-[var(--bg-card)]"
            : isUploading
              ? "border-[var(--border-subtle)] bg-[var(--bg-card)]"
              : "border-[var(--border-default)] bg-[var(--bg-card)] hover:border-[var(--border-hover)] cursor-pointer"
      }`}
    >
      <input ref={inputRef} type="file" className="hidden" onChange={(e) => { const f = e.target.files?.[0]; if (f) handleFile(f); }} />

      {isUploading ? (
        <div className="flex flex-col items-center gap-3">
          <Loader2 size={20} className="animate-spin text-[var(--accent)]" />
          <div className="text-center">
            <p className="text-[13px]">Uploading</p>
            <p className="text-[12px] font-mono text-[var(--text-muted)] mt-0.5">{selectedFile?.name}</p>
          </div>
        </div>
      ) : showPasswordPrompt ? (
        <div className="w-full max-w-xs space-y-3 px-6 py-4" onClick={(e) => e.stopPropagation()}>
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-1.5 text-[13px]">
              <Archive size={14} className="text-[var(--text-muted)]" />
              <span className="font-mono text-[12px] truncate max-w-[200px]">{selectedFile.name}</span>
            </div>
            <button onClick={clearSelection} className="text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors">
              <X size={14} />
            </button>
          </div>
          <div>
            <label className="text-[11px] text-[var(--text-muted)] mb-1 block">
              <Lock size={10} className="inline mr-1" />Password (leave blank if none)
            </label>
            <div className="relative">
              <input
                type={showPassword ? "text" : "password"}
                value={archivePassword}
                onChange={(e) => setArchivePassword(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter") submitFile(selectedFile, archivePassword || undefined); }}
                placeholder="infected"
                className="input w-full px-3 py-2 pr-8 font-mono text-[13px]"
                autoFocus
              />
              <button
                type="button"
                onClick={() => setShowPassword(!showPassword)}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors"
              >
                {showPassword ? <EyeOff size={13} /> : <Eye size={13} />}
              </button>
            </div>
          </div>
          <button
            onClick={() => submitFile(selectedFile, archivePassword || undefined)}
            className="btn-primary w-full justify-center px-4 py-2"
          >
            Analyze <ArrowRight size={13} />
          </button>
        </div>
      ) : (
        <div className="flex flex-col items-center gap-2 py-2">
          <Upload size={18} className="text-[var(--text-muted)]" />
          <p className="text-[13px]">Drop a file or click to browse</p>
          <p className="text-[11px] text-[var(--text-muted)]">
            exe &middot; dll &middot; ps1 &middot; js &middot; vbs &middot; doc &middot; pdf &middot; zip &middot; rar &mdash; max 50 MB
          </p>
        </div>
      )}

      {error && (
        <div className="absolute bottom-2 left-1/2 -translate-x-1/2 flex items-center gap-1.5 rounded-md bg-red-100 border border-red-200 text-red-700 dark:bg-red-950/80 dark:border-red-900/40 dark:text-red-400 px-2.5 py-1 text-[11px]">
          <AlertTriangle size={11} /> {error}
        </div>
      )}
    </div>
  );
}
