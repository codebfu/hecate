/** Options shared by tools that hand out transfer URLs. */
export interface TransferUrlOptions {
    /**
     * Public origin that routes `/api/v1/transfers/*` to the Hecate API
     * (`HECATE_TRANSFER_BASE_URL`, else `HECATE_PUBLIC_BASE_URL`, else the initialize Host).
     */
    transferBaseUrl?: string;
}
export declare function absoluteTransferUrl(baseUrl: string | undefined, path: string): string;
export declare function curlUploadCommand(uploadUrl: string): string;
export declare function curlDownloadCommand(downloadUrl: string): string;
/** One-line JSON for tool results: compact keeps the model context small. */
export declare function compactJsonResult(value: unknown): {
    content: Array<{
        type: "text";
        text: string;
    }>;
};
//# sourceMappingURL=transfer_urls.d.ts.map