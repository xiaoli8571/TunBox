import { BusinessError, commonEventManager, systemDateTime } from '@kit.BasicServicesKit';
import { fileIo as fs } from '@kit.CoreFileKit';
import { AppLogger } from '../utils/AppLogger';
import { UnifiedScheduler } from './UnifiedScheduler';

export const SUBSCRIPTION_WORK_ID: number = 20260101;
export const SUBSCRIPTION_BUNDLE_NAME: string = 'com.tunbox.client';
export const SUBSCRIPTION_HANDOFF_EVENT: string = SUBSCRIPTION_BUNDLE_NAME + '.subscription.HANDOFF';
export const SUBSCRIPTION_WORK_RELEASED_EVENT: string = SUBSCRIPTION_BUNDLE_NAME + '.subscription.WORK_RELEASED';
const WOULD_BLOCK = 13900034;
// WorkScheduler's documented maximum execution window, including a stop on timeout.
const WORK_RUN_LIMIT_MS = 2 * 60 * 1000;

export class SubscriptionStorageLock {
  // The main UI and QuickToggle share this lease. The legacy card can also start a
  // connection from its own process, so its lease must be compatible with the UI's.
  // The scheduled writer can only open its tables when neither process has a lease.
  private static uiOwner: Promise<fs.File | null> | null = null;

  static async acquireForUi(context: Context): Promise<void> {
    if (SubscriptionStorageLock.uiOwner === null) {
      const pending = SubscriptionStorageLock.acquire(context, false);
      SubscriptionStorageLock.uiOwner = pending;
      pending.catch((): void => {
        SubscriptionStorageLock.uiOwner = null;
      });
    }
    await SubscriptionStorageLock.uiOwner;
  }

  static async waitForUiOwner(): Promise<void> {
    await SubscriptionStorageLock.uiOwner;
  }

  static hasUiOwner(): boolean {
    return SubscriptionStorageLock.uiOwner !== null;
  }

  static async acquireForWork(context: Context): Promise<fs.File | null> {
    return SubscriptionStorageLock.acquire(context, true);
  }

  static async releaseWork(file: fs.File): Promise<void> {
    await fs.close(file);
    SubscriptionStorageLock.publish(SUBSCRIPTION_WORK_RELEASED_EVENT);
  }

  private static publish(event: string): void {
    try {
      commonEventManager.publish(event, { bundleName: SUBSCRIPTION_BUNDLE_NAME },
        (err: BusinessError): void => {
          if (err) { AppLogger.warn('SubscriptionStorageLock', `publish ${event}: ${AppLogger.errText(err)}`); }
        });
    } catch (e) {
      AppLogger.warn('SubscriptionStorageLock', `publish ${event}: ${AppLogger.errText(e)}`);
    }
  }

  private static tryAcquire(file: fs.File, exclusive: boolean): boolean {
    try {
      file.tryLock(exclusive);
      return true;
    } catch (e) {
      if ((e as BusinessError).code === WOULD_BLOCK) { return false; }
      throw new Error(AppLogger.errText(e));
    }
  }

  private static waitForHandoff(file: fs.File): Promise<void> {
    const deadline = systemDateTime.getUptime(systemDateTime.TimeType.STARTUP) + WORK_RUN_LIMIT_MS;
    return new Promise<void>((resolve, reject) => {
      const token = UnifiedScheduler.every((): void => {
        try {
          if (SubscriptionStorageLock.tryAcquire(file, false)) {
            UnifiedScheduler.clear(token);
            resolve();
          } else if (systemDateTime.getUptime(systemDateTime.TimeType.STARTUP) >= deadline) {
            throw new Error('后台订阅更新交接超时，请稍后重试');
          }
        } catch (e) {
          UnifiedScheduler.clear(token);
          reject(new Error(AppLogger.errText(e)));
        }
      }, 250);
    });
  }

  private static async acquire(context: Context, work: boolean): Promise<fs.File | null> {
    // Keep the inode in filesDir across cache sweeps so all processes contend on the same lock.
    const file = await fs.open(`${context.filesDir}/subscription-store.lock`, fs.OpenMode.READ_WRITE | fs.OpenMode.CREATE);
    try {
      if (SubscriptionStorageLock.tryAcquire(file, work)) { return file; }
      if (!work) {
        // Let the worker finish its active write. A nonblocking wait also covers
        // a lost event or a work process that the OS has suspended or reclaimed.
        SubscriptionStorageLock.publish(SUBSCRIPTION_HANDOFF_EVENT);
        await SubscriptionStorageLock.waitForHandoff(file);
        return file;
      }
    } catch (e) {
      await fs.close(file);
      throw new Error(AppLogger.errText(e));
    }
    await fs.close(file);
    return null;
  }
}
