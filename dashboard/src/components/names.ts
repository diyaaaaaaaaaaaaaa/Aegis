import { humanRule } from "../data";
import type { Ref } from "../types";

// Plain-words names for the lab's resources, AWS actions and attack rules. The
// full technical name always stays in the hover text; anything not listed falls
// back to its own name without the "aegis-lab-" prefix, hyphens turned into spaces.

const WORDS: Record<string, string> = {
  // starting users: named for the one permission each holds
  "createnewpolicyversion-user": "Create policy version",
  "lambda-passrole-invoke-user": "Pass role to Lambda",
  "updateassumerolepolicy-user": "Update trust policy",
  "attachuserpolicy-user": "Attach user policy",
  "putuserpolicy-user": "Put user policy",
  "lambda-editexistingfunction-user": "Edit existing Lambda",
  "sts-assumerole-user": "Assume role",
  "createaccesskey-user": "Create access key",
  "ssm-sendcommand-user": "SSM send command",
  "createnewpolicyversion-policy": "Create policy version policy",
  "leaked-user": "Leaked key user",
  "admin-user": "Admin user",
  // roles and the rest
  "lambda-passable-admin-role": "Passable admin role",
  "locked-admin-role": "Locked admin role",
  "admin-role": "Admin role",
  "lambda-exec-role": "Lambda execution role",
  "ec2-privileged-role": "EC2 privileged role",
  "ec2-privileged-profile": "EC2 privileged profile",
  "app-fn": "App Lambda function",
  app: "App server (EC2)",
  "/aegis-lab/app/db_password": "DB password (SSM)",
  AWS_ACCESS_KEY_ID: "Access key in S3 file",
};

export function readable(r: Ref): string {
  const bare = r.name.replace(/^aegis-lab-/, "");
  if (WORDS[bare]) return WORDS[bare];
  if (r.name in WORDS) return WORDS[r.name];
  if (/^data-[0-9a-f]{8}$/.test(bare)) return "Data bucket";
  if (/^aegis-proof-[0-9a-f]+$/.test(r.name)) return "Proof function";
  if (!r.name.startsWith("aegis-lab-")) return r.name; // "Internet", "Account admin"
  const words = bare.replace(/-/g, " ");
  return words[0].toUpperCase() + words.slice(1);
}

export const readableName = (name: string) => readable({ label: "", name });

const SERVICE: Record<string, string> = {
  iam: "IAM",
  sts: "STS",
  ssm: "SSM",
  s3: "S3",
  ec2: "EC2",
  lambda: "Lambda",
  cloudtrail: "CloudTrail",
};

/** "iam:UpdateAssumeRolePolicy" -> "Update assume role policy (IAM)". */
export function readableAction(op: string): string {
  const [svc, name] = op.split(":");
  if (!name) return op;
  const words = name.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase();
  return `${words[0].toUpperCase()}${words.slice(1)} (${SERVICE[svc] ?? svc})`;
}

/** "CAN_UPDATE_TRUST" -> "Can update trust". */
export function readableRule(t: string): string {
  const w = humanRule(t);
  return w[0].toUpperCase() + w.slice(1);
}

/** "fix-updateassumerolepolicy" -> "Fix: Update trust policy" (falls back to the id's own words). */
export function readableFix(id: string): string {
  const slug = id.replace(/^fix-/, "");
  return `Fix: ${WORDS[`${slug}-user`] ?? slug.replace(/-/g, " ")}`;
}

const ARN_KIND: Record<string, string> = {
  user: "User",
  role: "Role",
  policy: "Policy",
  "assumed-role": "Assumed role",
  function: "Lambda function",
  instance: "Instance",
  parameter: "SSM parameter",
  document: "SSM document",
};

/** An AWS ARN as "Kind: plain name"; anything that is not an ARN comes back unchanged. */
export function readableArn(arn: string): string {
  const m = /^arn:aws:([a-z0-9-]+):[a-z0-9-]*:\d*:(.+)$/.exec(arn);
  if (!m) return arn;
  const [, svc, resource] = m;
  if (svc === "s3") {
    const [bucket, ...key] = resource.split("/");
    return `${readableName(bucket)}${key.length ? ` › ${key.join("/")}` : ""}`;
  }
  const k = /^([a-z-]+)[/:](.+)$/.exec(resource);
  if (!k) return arn;
  const kind = ARN_KIND[k[1]] ?? k[1];
  const name = k[1] === "parameter" ? `/${k[2]}` : k[2].split("/")[0];
  return `${kind}: ${readableName(name)}`;
}

/** Free text from the backend with ARNs, AWS action names and lab names put into words. */
export function plain(text: string): string {
  return text
    .replace(/arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d*:[^\s,;)]+/g, (a) => readableArn(a))
    .replace(/\b(iam|sts|lambda|s3|ssm|ec2|cloudtrail):[A-Z][A-Za-z]+/g, (a) => readableAction(a))
    .replace(/\baegis-lab-[a-z0-9-]*[a-z0-9]/g, (n) => readableName(n));
}
