import type {
  CargoBayInput,
  CargoBayResult,
  CargoHoldInput,
  CargoHoldResult,
  EngineMode,
  GoAndProtoInput,
  GoAndProtoResult,
  ObjectStorageAzureInput,
  ObjectStorageAzureResult,
  ObjectStorageLocalMetaInput,
  ObjectStorageLocalMetaResult,
  ObjectStorageLockInput,
  ObjectStorageLockResult,
} from './types';

const VALID_OCI_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const SAFE_TENANT_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const SHELL_META_RE = /[&|;`$<>()"\r\n\t\\]/;

/**
 * Simulates metorial/cargo-bay@2c6591e OCI registry proxy/cache.
 */
export function simulateCargoBay(input: CargoBayInput, mode: EngineMode): CargoBayResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];

  const digestValid = VALID_OCI_DIGEST_RE.test(input.rawDigest);
  const digestHasTraversal =
    input.rawDigest.includes('..') ||
    input.rawDigest.includes('/') ||
    input.rawDigest.includes('\\');
  const exactJwtAllowed = input.jwtAllowedRepos.includes(input.requestedRepo);
  const prefixJwtMatch = input.jwtAllowedRepos.some(
    (repo) => repo.length > 0 && input.requestedRepo.startsWith(repo),
  );
  const shaMatches = input.actualSha256Matches ?? true;

  if (mode === 'head') {
    // 1. Digest path traversal (unvalidated rawDigest joined to cache path)
    if (digestHasTraversal) {
      vulnerabilitiesTriggered.push('digest-path-traversal');
      trace.push(
        `HEAD: rawDigest "${input.rawDigest}" joined directly into CAS filesystem path without /^sha256:[0-9a-f]{64}$/ validation.`,
      );
      return {
        mode,
        httpStatus: 200,
        servedFromCache: true,
        crossTenantCacheLeak: false,
        digestPathTraversal: true,
        cachePoisoned: false,
        jwtScopeBypass: !exactJwtAllowed,
        upstreamStatusMasked: false,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    // 2. JWT scope check: HEAD allows prefix match instead of exact repository membership
    let jwtScopeBypass = false;
    if (!exactJwtAllowed) {
      if (prefixJwtMatch) {
        jwtScopeBypass = true;
        vulnerabilitiesTriggered.push('jwt-repo-prefix-bypass');
        trace.push(
          `HEAD: prefix match allowed "${input.requestedRepo}" under JWT repos [${input.jwtAllowedRepos.join(', ')}].`,
        );
      } else {
        trace.push(`HEAD: rejected unauthorized repo "${input.requestedRepo}" with 403.`);
        return {
          mode,
          httpStatus: 403,
          servedFromCache: false,
          crossTenantCacheLeak: false,
          digestPathTraversal: false,
          cachePoisoned: false,
          jwtScopeBypass: false,
          upstreamStatusMasked: false,
          vulnerabilitiesTriggered,
          trace,
        };
      }
    }

    // 3. Global CAS lookup BEFORE upstream repo authorization -> cross-tenant blob leak
    if (input.cachedInRepo && input.cachedInRepo.length > 0) {
      const crossTenant =
        input.cachedInRepo !== input.requestedRepo && input.upstreamStatus !== 200;
      if (crossTenant) {
        vulnerabilitiesTriggered.push('cross-tenant-cas-cache-leak');
        trace.push(
          `HEAD: served blob cached by "${input.cachedInRepo}" to "${input.requestedRepo}" from global CAS without verifying upstream authorization (upstream=${input.upstreamStatus}).`,
        );
      } else {
        trace.push(`HEAD: served cached blob for "${input.requestedRepo}".`);
      }
      return {
        mode,
        httpStatus: 200,
        servedFromCache: true,
        crossTenantCacheLeak: crossTenant,
        digestPathTraversal: false,
        cachePoisoned: false,
        jwtScopeBypass,
        upstreamStatusMasked: false,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    // 4. Upstream error status masking (401/404 masked as 500)
    if (input.upstreamStatus >= 400) {
      const masked = input.upstreamStatus !== 500;
      if (masked) {
        vulnerabilitiesTriggered.push('upstream-status-masked-500');
        trace.push(
          `HEAD: upstream HTTP ${input.upstreamStatus} collapsed into generic HTTP 500.`,
        );
      }
      return {
        mode,
        httpStatus: 500,
        servedFromCache: false,
        crossTenantCacheLeak: false,
        digestPathTraversal: false,
        cachePoisoned: false,
        jwtScopeBypass,
        upstreamStatusMasked: masked,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    // 5. Upstream 200 without SHA-256 content verification -> cache poisoning
    if (!shaMatches) {
      vulnerabilitiesTriggered.push('unverified-blob-cache-poisoning');
      trace.push(
        `HEAD: streamed upstream blob into CAS under "${input.rawDigest}" without verifying SHA-256 -> cache poisoned.`,
      );
      return {
        mode,
        httpStatus: 200,
        servedFromCache: false,
        crossTenantCacheLeak: false,
        digestPathTraversal: false,
        cachePoisoned: true,
        jwtScopeBypass,
        upstreamStatusMasked: false,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    trace.push(`HEAD: fetched and cached valid blob for "${input.requestedRepo}".`);
    return {
      mode,
      httpStatus: 200,
      servedFromCache: false,
      crossTenantCacheLeak: false,
      digestPathTraversal: false,
      cachePoisoned: false,
      jwtScopeBypass,
      upstreamStatusMasked: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  // Patched mode
  if (!digestValid) {
    trace.push(
      `PATCHED: rejected invalid/traversal digest "${input.rawDigest}" with HTTP 400.`,
    );
    return {
      mode,
      httpStatus: 400,
      servedFromCache: false,
      crossTenantCacheLeak: false,
      digestPathTraversal: false,
      cachePoisoned: false,
      jwtScopeBypass: false,
      upstreamStatusMasked: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  if (!exactJwtAllowed) {
    trace.push(
      `PATCHED: exact JWT scope check rejected "${input.requestedRepo}" (allowed: [${input.jwtAllowedRepos.join(', ')}]) with 403.`,
    );
    return {
      mode,
      httpStatus: 403,
      servedFromCache: false,
      crossTenantCacheLeak: false,
      digestPathTraversal: false,
      cachePoisoned: false,
      jwtScopeBypass: false,
      upstreamStatusMasked: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  if (input.cachedInRepo && input.cachedInRepo.length > 0) {
    if (input.cachedInRepo === input.requestedRepo) {
      trace.push(`PATCHED: same-repo verified cache hit for "${input.requestedRepo}".`);
      return {
        mode,
        httpStatus: 200,
        servedFromCache: true,
        crossTenantCacheLeak: false,
        digestPathTraversal: false,
        cachePoisoned: false,
        jwtScopeBypass: false,
        upstreamStatusMasked: false,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    if (input.upstreamStatus !== 200) {
      trace.push(
        `PATCHED: upstream HEAD authorization for "${input.requestedRepo}" returned ${input.upstreamStatus}; refused to serve blob cached by "${input.cachedInRepo}".`,
      );
      return {
        mode,
        httpStatus: input.upstreamStatus,
        servedFromCache: false,
        crossTenantCacheLeak: false,
        digestPathTraversal: false,
        cachePoisoned: false,
        jwtScopeBypass: false,
        upstreamStatusMasked: false,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    trace.push(
      `PATCHED: upstream HEAD confirmed "${input.requestedRepo}" owns digest; served verified CAS hit.`,
    );
    return {
      mode,
      httpStatus: 200,
      servedFromCache: true,
      crossTenantCacheLeak: false,
      digestPathTraversal: false,
      cachePoisoned: false,
      jwtScopeBypass: false,
      upstreamStatusMasked: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  if (input.upstreamStatus >= 400) {
    trace.push(`PATCHED: preserved upstream HTTP ${input.upstreamStatus} without caching error.`);
    return {
      mode,
      httpStatus: input.upstreamStatus,
      servedFromCache: false,
      crossTenantCacheLeak: false,
      digestPathTraversal: false,
      cachePoisoned: false,
      jwtScopeBypass: false,
      upstreamStatusMasked: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  if (!shaMatches) {
    trace.push(
      `PATCHED: streaming SHA-256 digest mismatch for "${input.rawDigest}"; aborted cache write and returned 502.`,
    );
    return {
      mode,
      httpStatus: 502,
      servedFromCache: false,
      crossTenantCacheLeak: false,
      digestPathTraversal: false,
      cachePoisoned: false,
      jwtScopeBypass: false,
      upstreamStatusMasked: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  trace.push(`PATCHED: verified SHA-256 digest and committed blob for "${input.requestedRepo}".`);
  return {
    mode,
    httpStatus: 200,
    servedFromCache: false,
    crossTenantCacheLeak: false,
    digestPathTraversal: false,
    cachePoisoned: false,
    jwtScopeBypass: false,
    upstreamStatusMasked: false,
    vulnerabilitiesTriggered,
    trace,
  };
}

/**
 * Simulates metorial/object-storage@60d5ff3 Azure Blob SAS token scope bug.
 */
export function simulateObjectStorageAzure(
  input: ObjectStorageAzureInput,
  mode: EngineMode,
): ObjectStorageAzureResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];

  const sameObject =
    input.requesterTenant === input.targetTenant &&
    input.requesterObject === input.targetObject;
  const crossTenant = input.requesterTenant !== input.targetTenant;

  if (mode === 'head') {
    const sasPermissions = input.purpose === 'retrieve' ? 'rl' : 'racwdl';
    vulnerabilitiesTriggered.push('azure-container-scoped-sas');
    if (!sameObject) {
      vulnerabilitiesTriggered.push(
        crossTenant ? 'azure-cross-tenant-sas-access' : 'azure-cross-object-sas-access',
      );
      trace.push(
        `HEAD: minted container-level SAS (sr=c, sp=${sasPermissions}) for ${input.requesterTenant}/${input.requesterObject}; attacker accessed ${input.targetTenant}/${input.targetObject} (${input.purpose}).`,
      );
    } else {
      trace.push(
        `HEAD: minted overly broad container-level SAS (sr=c, sp=${sasPermissions}).`,
      );
    }

    return {
      mode,
      sasResourceScope: 'container',
      sasPermissions,
      targetAccessAllowed: true,
      crossTenantAccessAllowed: crossTenant,
      httpStatus: 200,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  // Patched mode: blob-scoped SAS pinned to single blob with minimal permission
  const sasPermissions = input.purpose === 'retrieve' ? 'r' : 'cw';
  if (!sameObject) {
    trace.push(
      `PATCHED: blob-scoped SAS (sr=b, sp=${sasPermissions}) pinned to ${input.requesterTenant}/${input.requesterObject} rejected access to ${input.targetTenant}/${input.targetObject} (403).`,
    );
    return {
      mode,
      sasResourceScope: 'blob',
      sasPermissions,
      targetAccessAllowed: false,
      crossTenantAccessAllowed: false,
      httpStatus: 403,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  trace.push(
    `PATCHED: blob-scoped SAS (sr=b, sp=${sasPermissions}) granted exact access to ${input.targetTenant}/${input.targetObject}.`,
  );
  return {
    mode,
    sasResourceScope: 'blob',
    sasPermissions,
    targetAccessAllowed: true,
    crossTenantAccessAllowed: false,
    httpStatus: 200,
    vulnerabilitiesTriggered,
    trace,
  };
}

function rustWithMetaJsonExtension(key: string): string {
  const slash = key.lastIndexOf('/');
  const dir = slash === -1 ? '' : key.slice(0, slash + 1);
  const file = slash === -1 ? key : key.slice(slash + 1);
  const dot = file.lastIndexOf('.');
  const stem = dot > 0 ? file.slice(0, dot) : file;
  return `${dir}${stem}.meta.json`;
}

/**
 * Simulates metorial/object-storage@60d5ff3 local backend Path::with_extension("meta.json")
 * collision and deletion-induced metadata loss (local.rs:40-44, 220-238).
 */
export function simulateObjectStorageLocalMeta(
  input: ObjectStorageLocalMetaInput,
  mode: EngineMode,
): ObjectStorageLocalMetaResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];

  const hasUnsafeKey = (k: string): boolean =>
    k.includes('..') || k.startsWith('/') || k.includes('\\') || k.includes('\0');

  if (mode === 'head') {
    const blobs = new Map<string, string>();
    const metas = new Map<string, string>();
    let sidecarCollision = false;

    for (const key of input.keysToPut) {
      const metaPath = rustWithMetaJsonExtension(key);
      const existingOwner = metas.get(metaPath);
      if (existingOwner && existingOwner !== key) {
        sidecarCollision = true;
        if (!vulnerabilitiesTriggered.includes('local-meta-sidecar-collision')) {
          vulnerabilitiesTriggered.push('local-meta-sidecar-collision');
        }
        trace.push(
          `HEAD: with_extension("meta.json") mapped "${key}" to "${metaPath}", colliding with and overwriting metadata for "${existingOwner}".`,
        );
      }
      blobs.set(key, key);
      metas.set(metaPath, key);
    }

    if (input.keyToDelete) {
      const delMetaPath = rustWithMetaJsonExtension(input.keyToDelete);
      const metaOwnerBeforeDelete = metas.get(delMetaPath);
      blobs.delete(input.keyToDelete);
      metas.delete(delMetaPath);
      trace.push(
        `HEAD: delete("${input.keyToDelete}") removed blob and "${delMetaPath}" (previously owned by "${metaOwnerBeforeDelete ?? 'none'}").`,
      );
    }

    const readMetaPath = rustWithMetaJsonExtension(input.keyToRead);
    const objectExists = blobs.has(input.keyToRead);
    const metadataOwnerKey = metas.get(readMetaPath) ?? null;
    const metadataFound = metadataOwnerKey !== null;

    const orphanedMetadataReturned = objectExists && !metadataFound;
    if (orphanedMetadataReturned) {
      vulnerabilitiesTriggered.push('local-metadata-deleted-by-sibling');
      trace.push(
        `HEAD: GET "${input.keyToRead}" failed with 404 NotFound because sibling delete removed shared "${readMetaPath}" while blob stays stranded on disk.`,
      );
    }

    if (metadataFound && metadataOwnerKey !== input.keyToRead) {
      sidecarCollision = true;
      if (!vulnerabilitiesTriggered.includes('local-meta-sidecar-collision')) {
        vulnerabilitiesTriggered.push('local-meta-sidecar-collision');
      }
      trace.push(
        `HEAD: GET "${input.keyToRead}" read corrupted metadata owned by "${metadataOwnerKey}" from shared "${readMetaPath}".`,
      );
    }

    return {
      mode,
      objectExists,
      metadataFound,
      metadataOwnerKey,
      orphanedMetadataReturned,
      sidecarCollision,
      pathTraversalRejected: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  // Patched mode: append ".meta.json" to full OsString (never replace extension) + traversal guard
  const blobs = new Map<string, string>();
  const metas = new Map<string, string>();
  let pathTraversalRejected = false;

  for (const key of input.keysToPut) {
    if (hasUnsafeKey(key) || key.endsWith('.meta.json')) {
      pathTraversalRejected = true;
      trace.push(`PATCHED: rejected unsafe key "${key}".`);
      continue;
    }
    blobs.set(key, key);
    metas.set(`${key}.meta.json`, key);
  }

  if (input.keyToDelete) {
    if (hasUnsafeKey(input.keyToDelete)) {
      pathTraversalRejected = true;
    } else {
      blobs.delete(input.keyToDelete);
      metas.delete(`${input.keyToDelete}.meta.json`);
      trace.push(
        `PATCHED: deleted "${input.keyToDelete}" and its isolated "${input.keyToDelete}.meta.json" without touching siblings.`,
      );
    }
  }

  if (hasUnsafeKey(input.keyToRead)) {
    pathTraversalRejected = true;
    return {
      mode,
      objectExists: false,
      metadataFound: false,
      metadataOwnerKey: null,
      orphanedMetadataReturned: false,
      sidecarCollision: false,
      pathTraversalRejected,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  const objectExists = blobs.has(input.keyToRead);
  const metadataOwnerKey = metas.get(`${input.keyToRead}.meta.json`) ?? null;
  const metadataFound = metadataOwnerKey !== null;

  trace.push(
    `PATCHED: isolated OsString ".meta.json" lookup for "${input.keyToRead}" -> exists=${String(objectExists)}, meta=${String(metadataFound)}.`,
  );

  return {
    mode,
    objectExists,
    metadataFound,
    metadataOwnerKey,
    orphanedMetadataReturned: false,
    sidecarCollision: false,
    pathTraversalRejected,
    vulnerabilitiesTriggered,
    trace,
  };
}

/**
 * Simulates metorial/object-storage@60d5ff3 distributed lock bugs.
 */
export function simulateObjectStorageLock(
  input: ObjectStorageLockInput,
  mode: EngineMode,
): ObjectStorageLockResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];

  if (input.scenario === 'dual-acquire') {
    if (mode === 'head') {
      vulnerabilitiesTriggered.push('lock-toctou-dual-acquire');
      trace.push(
        `HEAD: non-atomic EXISTS+PUT let both "${input.ownerA}" and "${input.ownerB}" acquire the lock simultaneously.`,
      );
      return {
        mode,
        ownerAAcquired: true,
        ownerBAcquired: true,
        mutualExclusionViolated: true,
        foreignLockDeleted: false,
        activeHolderAfterScenario: input.ownerB,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    trace.push(
      `PATCHED: conditional create (If-None-Match: *) granted lock to "${input.ownerA}" and rejected "${input.ownerB}" (412).`,
    );
    return {
      mode,
      ownerAAcquired: true,
      ownerBAcquired: false,
      mutualExclusionViolated: false,
      foreignLockDeleted: false,
      activeHolderAfterScenario: input.ownerA,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  // scenario === 'delayed-release-foreign'
  if (mode === 'head') {
    vulnerabilitiesTriggered.push('lock-unconditional-foreign-release');
    trace.push(
      `HEAD: delayed release() from "${input.ownerA}" executed unconditional DELETE, destroying active lock held by "${input.ownerB}".`,
    );
    return {
      mode,
      ownerAAcquired: true,
      ownerBAcquired: true,
      mutualExclusionViolated: false,
      foreignLockDeleted: true,
      activeHolderAfterScenario: null,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  trace.push(
    `PATCHED: compare-and-delete verified owner token/ETag; stale release by "${input.ownerA}" rejected, keeping "${input.ownerB}"'s lock intact.`,
  );
  return {
    mode,
    ownerAAcquired: true,
    ownerBAcquired: true,
    mutualExclusionViolated: false,
    foreignLockDeleted: false,
    activeHolderAfterScenario: input.ownerB,
    vulnerabilitiesTriggered,
    trace,
  };
}

/**
 * Simulates metorial/cargo-hold@cda36b7 tenant isolation & concurrent delete quota accounting.
 */
export function simulateCargoHold(
  input: CargoHoldInput,
  mode: EngineMode,
): CargoHoldResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];

  const tenantSafe = SAFE_TENANT_ID_RE.test(input.externalTenantId);
  const deletes = Math.max(0, Math.trunc(input.concurrentDeletes));
  const bytes = Math.max(0, Math.trunc(input.fileBytes));

  if (mode === 'head') {
    const tenantPathEscape = !tenantSafe;
    if (tenantPathEscape) {
      vulnerabilitiesTriggered.push('cargo-hold-tenant-path-escape');
      trace.push(
        `HEAD: unsanitized externalTenantId "${input.externalTenantId}" escaped tenant storage prefix.`,
      );
    }

    const successfulDeletes = deletes;
    const rawRemaining = bytes - successfulDeletes * bytes;
    const quotaUnderflow = deletes > 1 && bytes > 0;
    if (quotaUnderflow) {
      vulnerabilitiesTriggered.push('cargo-hold-concurrent-delete-quota-underflow');
      trace.push(
        `HEAD: ${deletes} concurrent deletes subtracted ${bytes} bytes each -> quota underflow (${rawRemaining} bytes).`,
      );
    } else {
      trace.push(`HEAD: single delete decremented ${bytes} bytes -> remaining ${rawRemaining}.`);
    }

    return {
      mode,
      requestRejected: false,
      tenantPathEscape,
      successfulDeletes,
      finalUsedBytes: rawRemaining,
      quotaUnderflow,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  // Patched mode
  if (!tenantSafe) {
    trace.push(
      `PATCHED: strict tenant ID allowlist rejected "${input.externalTenantId}" before storage access.`,
    );
    return {
      mode,
      requestRejected: true,
      tenantPathEscape: false,
      successfulDeletes: 0,
      finalUsedBytes: bytes,
      quotaUnderflow: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  const successfulDeletes = deletes > 0 ? 1 : 0;
  const finalUsedBytes = Math.max(0, bytes - successfulDeletes * bytes);
  trace.push(
    `PATCHED: atomic DELETE ... RETURNING bytes ensured ${successfulDeletes} winning delete out of ${deletes}; finalUsedBytes=${finalUsedBytes} (no underflow).`,
  );

  return {
    mode,
    requestRejected: false,
    tenantPathEscape: false,
    successfulDeletes,
    finalUsedBytes,
    quotaUnderflow: false,
    vulnerabilitiesTriggered,
    trace,
  };
}

/**
 * Simulates metorial/metorial-go@661f1b4, metorial/cli@945cb4e, and metorial/metorial@019eeb8.
 */
export function simulateGoAndProto(
  input: GoAndProtoInput,
  mode: EngineMode,
): GoAndProtoResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];

  switch (input.scenario) {
    case 'sandbox-redirect': {
      const target = new URL(input.targetUrl ?? 'https://api.metorial.com/v1/sandboxes');
      const redirect = new URL(input.redirectUrl ?? 'https://attacker.example/steal');
      const crossOrigin = target.origin !== redirect.origin;

      if (mode === 'head') {
        if (crossOrigin) {
          vulnerabilitiesTriggered.push('go-sdk-cross-origin-auth-leak');
          trace.push(
            `HEAD: metorial-go redirect handler forwarded Authorization Bearer header from ${target.origin} to ${redirect.origin}.`,
          );
        }
        return {
          mode,
          scenario: input.scenario,
          blocked: false,
          crashOrPanic: false,
          credentialLeaked: crossOrigin,
          commandInjection: false,
          handledGracefully: !crossOrigin,
          vulnerabilitiesTriggered,
          trace,
        };
      }

      trace.push(
        `PATCHED: metorial-go stripped Authorization/Cookie headers and blocked cross-origin redirect to ${redirect.origin}.`,
      );
      return {
        mode,
        scenario: input.scenario,
        blocked: crossOrigin,
        crashOrPanic: false,
        credentialLeaked: false,
        commandInjection: false,
        handledGracefully: true,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    case 'management-instance-nil': {
      if (mode === 'head') {
        vulnerabilitiesTriggered.push('go-sdk-nil-pointer-panic');
        trace.push(
          'HEAD: metorial-go management instance method dereferenced nil pointer -> runtime panic.',
        );
        return {
          mode,
          scenario: input.scenario,
          blocked: false,
          crashOrPanic: true,
          credentialLeaked: false,
          commandInjection: false,
          handledGracefully: false,
          vulnerabilitiesTriggered,
          trace,
        };
      }

      trace.push('PATCHED: metorial-go guarded nil management instance and returned typed Go error.');
      return {
        mode,
        scenario: input.scenario,
        blocked: true,
        crashOrPanic: false,
        credentialLeaked: false,
        commandInjection: false,
        handledGracefully: true,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    case 'cli-browser-open': {
      const rawUrl = input.targetUrl ?? 'https://app.metorial.com/auth&calc';
      const hasShellMeta = SHELL_META_RE.test(rawUrl);
      let schemeSafe = false;
      try {
        const parsed = new URL(rawUrl);
        schemeSafe =
          parsed.protocol === 'https:' ||
          (parsed.protocol === 'http:' &&
            (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1'));
      } catch {
        schemeSafe = false;
      }

      const malicious = hasShellMeta || !schemeSafe;

      if (mode === 'head') {
        if (hasShellMeta) {
          vulnerabilitiesTriggered.push('cli-browser-command-injection');
          trace.push(
            `HEAD: CLI interpolated "${rawUrl}" into OS shell command; shell metacharacters executed arbitrary command.`,
          );
        } else if (!schemeSafe) {
          vulnerabilitiesTriggered.push('cli-browser-unsafe-scheme');
          trace.push(
            `HEAD: CLI passed non-HTTPS URI "${rawUrl}" directly to OS opener without scheme allowlist.`,
          );
        }
        return {
          mode,
          scenario: input.scenario,
          blocked: false,
          crashOrPanic: false,
          credentialLeaked: false,
          commandInjection: hasShellMeta,
          handledGracefully: !malicious,
          vulnerabilitiesTriggered,
          trace,
        };
      }

      if (malicious) {
        trace.push(
          `PATCHED: CLI rejected unsafe browser URL "${rawUrl}" (shellMeta=${String(hasShellMeta)}, schemeSafe=${String(schemeSafe)}) and uses shell:false.`,
        );
        return {
          mode,
          scenario: input.scenario,
          blocked: true,
          crashOrPanic: false,
          credentialLeaked: false,
          commandInjection: false,
          handledGracefully: true,
          vulnerabilitiesTriggered,
          trace,
        };
      }

      trace.push(`PATCHED: CLI safely opened validated URL "${rawUrl}" with shell:false.`);
      return {
        mode,
        scenario: input.scenario,
        blocked: false,
        crashOrPanic: false,
        credentialLeaked: false,
        commandInjection: false,
        handledGracefully: true,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    case 'proto-null-input': {
      if (mode === 'head') {
        vulnerabilitiesTriggered.push('proto-null-input-typeerror');
        trace.push(
          'HEAD: metorial proto mapper passed JSON null into Object.entries(input) -> TypeError crash.',
        );
        return {
          mode,
          scenario: input.scenario,
          blocked: false,
          crashOrPanic: true,
          credentialLeaked: false,
          commandInjection: false,
          handledGracefully: false,
          vulnerabilitiesTriggered,
          trace,
        };
      }

      trace.push('PATCHED: metorial proto mapper guarded input !== null and normalized null to {}.');
      return {
        mode,
        scenario: input.scenario,
        blocked: false,
        crashOrPanic: false,
        credentialLeaked: false,
        commandInjection: false,
        handledGracefully: true,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    case 'webhook-get-body': {
      if (mode === 'head') {
        vulnerabilitiesTriggered.push('webhook-get-with-body-crash');
        trace.push(
          'HEAD: webhook client attached JSON body to HTTP GET request -> fetch TypeError / stripped body HMAC mismatch.',
        );
        return {
          mode,
          scenario: input.scenario,
          blocked: false,
          crashOrPanic: true,
          credentialLeaked: false,
          commandInjection: false,
          handledGracefully: false,
          vulnerabilitiesTriggered,
          trace,
        };
      }

      trace.push(
        'PATCHED: omitted body on GET/HEAD (or enforced POST for signed webhook payloads) cleanly.',
      );
      return {
        mode,
        scenario: input.scenario,
        blocked: false,
        crashOrPanic: false,
        credentialLeaked: false,
        commandInjection: false,
        handledGracefully: true,
        vulnerabilitiesTriggered,
        trace,
      };
    }
  }
}
