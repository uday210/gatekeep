import { and, asc, eq, inArray, or, sql } from 'drizzle-orm';
import type { Db } from './db/client.js';
import { appAssignments, applications, groupMembers, oidcClients } from './db/schema.js';

/** A user can use an app if it's assigned to them directly or to a group they're in. */
const assignedTo = (userId: string) =>
  or(
    eq(appAssignments.userId, userId),
    inArray(appAssignments.groupId, sql`(select ${groupMembers.groupId} from ${groupMembers} where ${groupMembers.userId} = ${userId})`),
  );

export async function isAssigned(db: Db, tenantId: string, appId: string, userId: string): Promise<boolean> {
  const [row] = await db
    .select({ id: appAssignments.id })
    .from(appAssignments)
    .innerJoin(applications, eq(applications.id, appAssignments.appId))
    .where(and(eq(appAssignments.tenantId, tenantId), eq(appAssignments.appId, appId), eq(applications.status, 'active'), assignedTo(userId)))
    .limit(1);
  return Boolean(row);
}

/** Apps shown as tiles on a user's dashboard. */
export async function appsForUser(db: Db, tenantId: string, userId: string) {
  return db
    .selectDistinct({
      id: applications.id,
      name: applications.name,
      logoUrl: applications.logoUrl,
      protocol: applications.protocol,
      connector: applications.connector,
      initiateLoginUri: oidcClients.initiateLoginUri,
    })
    .from(applications)
    .innerJoin(appAssignments, eq(appAssignments.appId, applications.id))
    .leftJoin(oidcClients, eq(oidcClients.appId, applications.id))
    .where(and(eq(applications.tenantId, tenantId), eq(applications.status, 'active'), eq(applications.showInPortal, true), assignedTo(userId)))
    .orderBy(asc(applications.name));
}
