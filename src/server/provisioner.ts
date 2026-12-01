import { Turnkey } from "@turnkey/sdk-server";
import { randomUUID } from "node:crypto";
import type { Config } from "./config.js";

export interface Attestation {
  credentialId: string;
  clientDataJson: string;
  attestationObject: string;
  transports: string[];
}

export interface Provisioned {
  subOrgId: string;
  /** Address of the Ed25519 wallet account the vault key is derived from. */
  keyAddress: string;
}

/**
 * The server's only Turnkey power: create a sub-organization for a new user whose
 * single root credential is the user's own passkey. The server's API key gets no
 * access inside that sub-organization, so it cannot sign, export, or read keys.
 */
export interface Provisioner {
  createAccount(userName: string, challenge: string, attestation: Attestation): Promise<Provisioned>;
  findByCredentialId(credentialId: string): Promise<string | undefined>;
}

export class TurnkeyProvisioner implements Provisioner {
  private api: ReturnType<Turnkey["apiClient"]>;
  private orgId: string;

  constructor(cfg: Config) {
    this.orgId = cfg.organizationId!;
    this.api = new Turnkey({
      apiBaseUrl: cfg.turnkeyBaseUrl,
      apiPublicKey: cfg.apiPublicKey!,
      apiPrivateKey: cfg.apiPrivateKey!,
      defaultOrganizationId: this.orgId,
    }).apiClient();
  }

  async createAccount(userName: string, challenge: string, attestation: Attestation): Promise<Provisioned> {
    const res = (await this.api.createSubOrganization({
      subOrganizationName: `fv-${randomUUID()}`,
      rootUsers: [
        {
          userName,
          apiKeys: [],
          oauthProviders: [],
          authenticators: [
            {
              authenticatorName: "Primary passkey",
              challenge,
              attestation: attestation as never,
            },
          ],
        },
      ],
      rootQuorumThreshold: 1,
      wallet: {
        walletName: "frankenvault-keys",
        accounts: [
          {
            curve: "CURVE_ED25519",
            pathFormat: "PATH_FORMAT_BIP32",
            path: "m/44'/501'/0'/0'",
            addressFormat: "ADDRESS_FORMAT_SOLANA",
          },
        ],
      },
    })) as unknown as {
      subOrganizationId?: string;
      wallet?: { addresses?: string[] };
      activity?: { result?: { createSubOrganizationResultV7?: R; createSubOrganizationResultV8?: R } };
    };
    type R = { subOrganizationId: string; wallet?: { addresses?: string[] } };
    const r = res.activity?.result?.createSubOrganizationResultV8 ?? res.activity?.result?.createSubOrganizationResultV7;
    const subOrgId = res.subOrganizationId ?? r?.subOrganizationId;
    const keyAddress = res.wallet?.addresses?.[0] ?? r?.wallet?.addresses?.[0];
    if (!subOrgId || !keyAddress) throw new Error("Turnkey returned an unexpected sub-organization response");
    return { subOrgId, keyAddress };
  }

  async findByCredentialId(credentialId: string): Promise<string | undefined> {
    const res = await this.api.getSubOrgIds({
      organizationId: this.orgId,
      filterType: "CREDENTIAL_ID",
      filterValue: credentialId,
    });
    return res.organizationIds?.[0];
  }
}

/** Used for local trials and tests. Creates nothing remote. */
export class DevProvisioner implements Provisioner {
  private byCred = new Map<string, string>();
  async createAccount(_u: string, _c: string, a: Attestation): Promise<Provisioned> {
    const subOrgId = randomUUID();
    this.byCred.set(a.credentialId, subOrgId);
    return { subOrgId, keyAddress: `dev-${subOrgId}` };
  }
  async findByCredentialId(id: string): Promise<string | undefined> {
    return this.byCred.get(id);
  }
}
