import { WorkSchedulerExtensionAbility, workScheduler } from '@kit.BackgroundTasksKit';
import { BusinessError, commonEventManager } from '@kit.BasicServicesKit';
import { SUBSCRIPTION_BUNDLE_NAME, SUBSCRIPTION_HANDOFF_EVENT, SUBSCRIPTION_WORK_ID } from
  '../commons/services/SubscriptionStorageLock';
import { SubscriptionUpdateScheduler } from '../commons/services/SubscriptionUpdateScheduler';
import { AppLogger } from '../commons/utils/AppLogger';
import { PersistentLogStore } from '../commons/services/PersistentLogStore';
import { initRustNativeBackends } from '../core/RustNative';

const TAG = 'SubscriptionWorkAbility';

export default class SubscriptionWorkAbility extends WorkSchedulerExtensionAbility {
  private running: boolean = false;
  private stoppedBySystem: boolean = false;
  private requestFinish: (() => void) | null = null;

  onWorkStart(work: workScheduler.WorkInfo): void {
    if (work.workId !== SUBSCRIPTION_WORK_ID || this.running) { return; }
    this.running = true;
    this.stoppedBySystem = false;
    AppLogger.info(TAG, `onWorkStart: workId=${work.workId}`);
    this.runRefresh(work);
  }

  private async runRefresh(work: workScheduler.WorkInfo): Promise<void> {
    let subscriber: commonEventManager.CommonEventSubscriber | null = null;
    let finishRequested = false;
    let resolveStop = (): void => {};
    const stop = new Promise<void>((resolve) => { resolveStop = resolve; });
    const finish = (): void => {
      if (this.requestFinish !== finish) { return; }
      finishRequested = true;
      resolveStop();
    };
    this.requestFinish = finish;
    try {
      initRustNativeBackends();
      PersistentLogStore.init(this.context, 'work');
      const info: commonEventManager.CommonEventSubscribeInfo = {
        events: [SUBSCRIPTION_HANDOFF_EVENT],
        publisherBundleName: SUBSCRIPTION_BUNDLE_NAME
      };
      subscriber = await commonEventManager.createSubscriber(info);
      commonEventManager.subscribe(subscriber, (err: BusinessError): void => {
        if (!err) { finish(); }
      });
      if (finishRequested) { return; }
      const result = await SubscriptionUpdateScheduler.instance().runScheduledRefresh(this.context,
        (): boolean => finishRequested, stop);
      AppLogger.info(TAG, `work refresh done: stale=${result.stale} launched=${result.launched} ${result.skippedReason}`);
    } catch (e) {
      AppLogger.warn(TAG, `work refresh failed: ${AppLogger.errText(e)}`);
    } finally {
      this.requestFinish = null;
      if (subscriber !== null) {
        try {
          commonEventManager.unsubscribe(subscriber, (err: BusinessError): void => {
            if (err) { AppLogger.warn(TAG, `unsubscribe from work handoff failed: ${AppLogger.errText(err)}`); }
          });
        } catch (e) {
          AppLogger.warn(TAG, `unsubscribe from work handoff failed: ${AppLogger.errText(e)}`);
        }
      }
      if (!this.stoppedBySystem) {
        try {
          // End this execution after writes settle, retaining the repeating registration.
          workScheduler.stopWork(work, false);
        } catch (e) {
          AppLogger.warn(TAG, `stopWork failed: ${AppLogger.errText(e)}`);
        }
      }
      this.running = false;
      PersistentLogStore.flush();
    }
  }

  onWorkStop(work: workScheduler.WorkInfo): void {
    if (work.workId !== SUBSCRIPTION_WORK_ID || !this.running) { return; }
    this.stoppedBySystem = true;
    this.requestFinish?.();
    AppLogger.info(TAG, `onWorkStop: workId=${work.workId}`);
  }
}
