/**
 * 亮 / 熄屏状态（2026-12-10）
 *
 * 连接期间 TaskProgressUpdater 每秒刷新一次实况窗 / 常驻卡（时长精确到秒）。UI 进程靠长时任务
 * 常驻，熄屏后这个 1s 时钟照样运行，每秒一次跨进程 notificationManager.publish，整夜不停。
 * 这里订阅系统亮 / 熄屏公共事件（订阅无需权限），供它熄屏停表、亮屏补帧后恢复。
 *
 * 约定：订阅失败、或读不到当前状态时一律按亮屏处理，行为与改造前一致。
 */
import { BusinessError, commonEventManager, power } from '@kit.BasicServicesKit';
import { AppLogger } from '../utils/AppLogger';

const TAG = 'ScreenStateWatch';

export type ScreenStateListener = (screenOn: boolean) => void;

export class ScreenStateWatch {
  private static subscriber: commonEventManager.CommonEventSubscriber | null = null;
  private static subscribing: boolean = false;
  private static screenOn: boolean = true;
  private static listeners: ScreenStateListener[] = [];

  /** 当前是否亮屏；尚未订阅成功或状态未知时为 true。 */
  static isScreenOn(): boolean {
    return ScreenStateWatch.screenOn;
  }

  /** 登记监听，并确保已订阅（进程级一次，幂等）。 */
  static addListener(listener: ScreenStateListener): void {
    if (ScreenStateWatch.listeners.indexOf(listener) < 0) {
      ScreenStateWatch.listeners.push(listener);
    }
    ScreenStateWatch.ensureSubscribed();
  }

  static removeListener(listener: ScreenStateListener): void {
    const index = ScreenStateWatch.listeners.indexOf(listener);
    if (index >= 0) { ScreenStateWatch.listeners.splice(index, 1); }
  }

  private static ensureSubscribed(): void {
    if (ScreenStateWatch.subscriber !== null || ScreenStateWatch.subscribing) {
      return;
    }
    ScreenStateWatch.subscribing = true;
    try {
      ScreenStateWatch.screenOn = power.isActive();
    } catch (e) {
      ScreenStateWatch.screenOn = true;
    }
    const info: commonEventManager.CommonEventSubscribeInfo = {
      events: [
        commonEventManager.Support.COMMON_EVENT_SCREEN_OFF,
        commonEventManager.Support.COMMON_EVENT_SCREEN_ON
      ]
    };
    commonEventManager.createSubscriber(info).then((sub: commonEventManager.CommonEventSubscriber): void => {
      ScreenStateWatch.subscriber = sub;
      ScreenStateWatch.subscribing = false;
      try {
        commonEventManager.subscribe(sub, (err: BusinessError, data: commonEventManager.CommonEventData): void => {
          if (err && err.code !== 0) {
            AppLogger.warn(TAG, `screen event error: ${AppLogger.errText(err)}`);
            return;
          }
          ScreenStateWatch.apply(data.event !== commonEventManager.Support.COMMON_EVENT_SCREEN_OFF);
        });
      } catch (e) {
        AppLogger.warn(TAG, `screen event subscribe threw: ${AppLogger.errText(e)}`);
        ScreenStateWatch.apply(true);
      }
    }).catch((e: Object): void => {
      ScreenStateWatch.subscribing = false;
      AppLogger.warn(TAG, `screen event subscriber create failed: ${AppLogger.errText(e)}`);
      ScreenStateWatch.apply(true);
    });
  }

  private static apply(on: boolean): void {
    if (on === ScreenStateWatch.screenOn) {
      return;
    }
    ScreenStateWatch.screenOn = on;
    for (const listener of ScreenStateWatch.listeners) {
      try {
        listener(on);
      } catch (e) {
        AppLogger.warn(TAG, `listener threw: ${AppLogger.errText(e)}`);
      }
    }
  }
}
