// WeTypeSpoof —— 让微信输入法认为自己跑在 iPhone16,2（15 Pro Max）上，
// 从而放出「语音免跳转」模式（官方只对 15 Pro 以上机型开放）。
//
// 关键：微信输入法启动时会用 -[WBUinGenerator checkDeviceMachine] 拿
// sysctlbyname("hw.machine") 的**真实**结果去校验并重写
// AppGroup/.../WBUin/DeviceMachine 缓存。所以只改缓存文件没用（会被改回），
// 必须让 sysctl 这一层就返回假机型，做到「文件 / sysctl / RN 层」三边一致。
//
// 覆盖面：sysctlbyname / uname / sysctl 三个入口统一改，只要有一处漏掉
// 就会出现「文件是 16,2、sysctl 是 15,3」的不一致，进而被 checkDeviceMachine 判回。
//
// 注入范围由 WeTypeSpoof.plist 限定，**必须用 Executables 而不是 Bundles**：
//   wxkb         主 App（设置页 UI、机型缓存写入方）
//   wxkb_plugin  键盘扩展（wc-voice 免跳转判定的实际执行方）
// 踩坑记录（1.0.0）：用 Bundles + "com.tencent.wetype.keyboard" 时，
// appex 进程里根本看不到本 dylib（实测 libellekit 在、WeTypeSpoof 不在，
// sysctlbyname("hw.machine") 仍是 iPhone15,3）⇒ UI 出得来但功能不生效。
// 同项目的 RainbowKeyboard 注入同一扩展用的是 Executables，照抄才生效。

#import <Foundation/Foundation.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <string.h>
#import <stdarg.h>
#import <unistd.h>
#import <execinfo.h>
#import <objc/message.h>
#import <substrate.h>

#define WTS_FAKE_MACHINE "iPhone16,2"

// 版本号由 Makefile 从 control 读取后注入（-DWTS_VERSION），保证「装的是哪一版」
// 在日志首行就能看到，不用再靠猜。
#ifndef WTS_VERSION
#define WTS_VERSION "dev"
#endif

static int (*wt_orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t);
static int (*wt_orig_uname)(struct utsname *);
static int (*wt_orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);

// sysctlbyname 的 oldlenp 是「in/out」参数：进函数时是调用方 buffer 容量，
// 出函数后被改成实际写入长度。必须在调用原函数**之前**把容量存下来，
// 否则后面的容量判断永远是拿实际长度比，write 会越界。
static int wt_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (!wt_orig_sysctlbyname) return -1;
    size_t cap = oldlenp ? *oldlenp : 0;
    int r = wt_orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    // hw.machine 与 hw.product 是微信输入法两条会读机型的路径，必须一起改；
    // 只改 hw.machine 会出现「一处是 16,2、一处是 15,3」的不一致。
    if (r == 0 && name && oldp && oldlenp &&
        (strcmp(name, "hw.machine") == 0 || strcmp(name, "hw.product") == 0)) {
        const char *fake = WTS_FAKE_MACHINE;
        size_t need = strlen(fake) + 1;
        // 调用方可能只问长度（oldp == NULL），这种情况交给原函数
        if (cap >= need) {
            memcpy(oldp, fake, need);
            *oldlenp = need;
        }
    }
    return r;
}

// uname 的 machine 字段在 utsname 的 offset 1024（5 × 256）。
// 部分第三方库用 uname() 而不是 sysctl，两条都得堵。
static int wt_uname(struct utsname *u) {
    if (!wt_orig_uname) return -1;
    int r = wt_orig_uname(u);
    if (r == 0 && u) {
        strlcpy(u->machine, WTS_FAKE_MACHINE, sizeof(u->machine));
    }
    return r;
}

static int wt_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (!wt_orig_sysctl) return -1;
    size_t cap = oldlenp ? *oldlenp : 0;
    int r = wt_orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (r == 0 && name && namelen >= 2 && oldp && oldlenp &&
        name[0] == CTL_HW && name[1] == HW_MACHINE) {
        const char *fake = WTS_FAKE_MACHINE;
        size_t need = strlen(fake) + 1;
        if (cap >= need) {
            memcpy(oldp, fake, need);
            *oldlenp = need;
        }
    }
    return r;
}

// MARK: - 进程内日志
// 同时往两个地方写，任一成功即可（沙盒权限因进程类型而异，不能只赌一个）：
//   1) 进程自己的沙盒 Documents/WeTypeSpoof.log  —— 主 App 就是微信输入法的主沙盒
//   2) AppGroup 容器 group.com.tencent.wetype    —— 主 App 与键盘扩展都有该权限
// 踩坑记录：
//   - 1.0.0/1.0.1 用「枚举 /var/mobile/Containers/Shared/AppGroup 找含 WBUin 的目录」，
//     沙盒进程没有枚举父目录的权限，contentsOfDirectoryAtPath 返回 nil ⇒ 日志静默丢失。
//   - 所以这里一律用「进程自己已知的路径」，绝不做父目录枚举。
static void WTLogWrite(NSString *path, NSString *line) {
    if (!path) return;
    FILE *f = fopen(path.fileSystemRepresentation, "a");
    if (f) {
        fputs(line.UTF8String, f);
        fclose(f);
    }
}

static void WTLog(NSString *fmt, ...) {
    static NSString *p1 = nil;   // 自身沙盒 Documents
    static NSString *p2 = nil;   // AppGroup
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *home = NSHomeDirectory();
        if (home.length) {
            NSString *docs = [home stringByAppendingPathComponent:@"Documents"];
            [[NSFileManager defaultManager] createDirectoryAtPath:docs
                                      withIntermediateDirectories:YES
                                                       attributes:nil
                                                            error:NULL];
            p1 = [docs stringByAppendingPathComponent:@"WeTypeSpoof.log"];
        }
        NSURL *gu = [[NSFileManager defaultManager]
                     containerURLForSecurityApplicationGroupIdentifier:@"group.com.tencent.wetype"];
        if (gu) p2 = [[gu path] stringByAppendingPathComponent:@"WeTypeSpoof.log"];
    });

    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSString *line = [NSString stringWithFormat:@"[%@ pid=%d %@] %@\n",
                      NSProcessInfo.processInfo.processName, getpid(),
                      [NSDate date], msg];
    WTLogWrite(p1, line);
    WTLogWrite(p2, line);
}

// 调用栈：用来回答「到底是谁在问 canUseWcVoice / 谁在发起跳转」。
// 只打前若干帧，符号名可能拿不到（release 二进制没符号表），但有模块+偏移就够定位。
static void WTBacktrace(const char *tag, int maxFrames) {
    void *cs[32];
    int n = backtrace(cs, 32);
    char **ss = backtrace_symbols(cs, n);
    if (ss) {
        for (int i = 1; i < n && i <= maxFrames; i++) {
            WTLog(@"  %s #%d %s", tag, i, ss[i] ? ss[i] : "?");
        }
        free(ss);
    } else {
        WTLog(@"  %s backtrace unavailable (%d frames)", tag, n);
    }
}


// 1.3.3：force 文件已废弃 —— 免跳转由设置页里的模式决定，不再需要外部开关顶着。
// 现在只保留一个「放行」核对文件：AppGroup 下存在 WeTypeSpoof.allowopen 时，
// 即使当前是免跳转模式也允许拉起主 App（用来做 A/B 对照）。
static BOOL WTAllowOpenFile(void) {
    static int cached = -1;
    if (cached < 0) {
        NSURL *gu = [[NSFileManager defaultManager]
                     containerURLForSecurityApplicationGroupIdentifier:@"group.com.tencent.wetype"];
        NSString *p = gu ? [[gu path] stringByAppendingPathComponent:@"WeTypeSpoof.allowopen"] : nil;
        cached = (p && [[NSFileManager defaultManager] fileExistsAtPath:p]) ? 1 : 0;
    }
    return cached == 1;
}

// 1.3.3 精简后仍保留的观测点：canUseWcVoice 只在值变化时打（1/2 类已删）。
%hook WBRootViewManager
- (BOOL)canUseWcVoice {
    BOOL r = %orig;
    // 1.3.3：这个方法在按住语音期间会被狂调（实测一轮 246 次），
    // 只在值变化时打，否则日志全被它冲掉。
    static int last = -1;
    if ((int)r != last) {
        last = (int)r;
        WTLog(@"canUseWcVoice = %d", (int)r);
        static int btDone = 0;
        if (btDone < 1) { btDone++; WTBacktrace("canUseWcVoice", 10); }
    }
    return r;
}
// 「跳去 App 录音」的唯一入口（find_sel_owner 确认在本类）。
- (void)_launchVoiceInputRecorderWithResolvedContext:(id)ctx {
    WTLog(@"LAUNCH recorder ctx=%@", ctx);
    WTBacktrace("launch", 12);
    %orig;
}
- (void)launchVoiceInputRecorderWithContext:(id)ctx {
    WTLog(@"DISPATCH launchVoiceInputRecorder ctx=%@", ctx);
    %orig;
}
%end

// ⭐ 真正的决策层 WBVoiceInputPolicy（全是**类方法**，在元类方法表里）。
// 反汇编 1.0.4 之后得到的完整判定链（appex 内，偏移以 wxkb_plugin 计）：
//
//   +[WBVoiceInputPolicy effectiveRecordingStandbyMode]      @0x6390
//       mode = [settings recordingStandbyMode]  // 无值则 defaultRecordingStandbyMode
//       if (mode == 1)  mode = [self ...PiP...];        // 1 不合法，回落
//       else if (mode == 2) {
//           if (![self isPluginRecordingSupported]) mode = 回落;   // ← 关键！
//       }
//       return mode;
//
//   +[WBVoiceInputPolicy isPluginRecordingSupported]         @0x6018
//       s = [[self deviceMachine] UTF8String];
//       if (sscanf(s, "iPhone%d,%d", &maj, &min) == 2) return maj > 15;   // 必须 ≥16
//       否则走 iPad 白名单
//
//   +[WBVoiceInputPolicy shouldUsePluginRecording]           @0x6480
//       return [self effectiveRecordingStandbyMode] == 2;
//
//   -[WBRootViewManager launchVoiceInputRecorderWithContext:]
//       ... if (![policy shouldUsePluginRecording]) -> 走另一条（拉 App）
//           else -> _launchVoiceInputRecorderWithResolvedContext:
//
// 也就是说：effectiveRecordingStandbyMode 返回 2 时才会走键盘内 WebView 录音，
// 返回 1 就是「快捷唤醒」（拉主 App）。
// 1.3.3 起这里**只观测、不改写**：模式完全由用户在设置页选的值决定，
// 这样「免跳转 / 快捷唤醒」随时可切。机型伪装保证 supported=1，
// 所以选 2 时不会再被回落掉。
%hook WBVoiceInputPolicy
+ (BOOL)isPluginRecordingSupported {
    BOOL r = %orig;
    static int last = -1;
    if ((int)r != last) { last = (int)r; WTLog(@"POLICY.isPluginRecordingSupported = %d", (int)r); }
    return r;
}
+ (NSInteger)effectiveRecordingStandbyMode {
    NSInteger r = %orig;
    // 这个方法在按住语音期间会被高频调用（实测 10 秒 491 次），
    // 只在「值变化」时打，否则日志会被冲掉看不到真正有用的东西。
    static long last = -1;
    if ((long)r != last) { last = (long)r; WTLog(@"POLICY.effectiveRecordingStandbyMode = %ld", (long)r); }
    // ⛔ 1.3.2 及以前这里会 force 成 2，导致用户在设置页选「快捷唤醒」也被顶成免跳转，
    //    模式彻底切不动。1.3.3 起恢复原生：存储写几就是几，机型伪装已经让 supported=1，
    //    选 2 自然返回 2，选 1 自然返回 1。
    return r;
}
+ (BOOL)shouldUsePluginRecording {
    BOOL r = %orig;
    static int last = -1;
    if ((int)r != last) { last = (int)r; WTLog(@"POLICY.shouldUsePluginRecording = %d", (int)r); }
    return r;
}
%end

// 证明键盘内 WebView 录音是否真的起来了。录音页是 loadHTMLString 内嵌的，
// 只要这行日志出现，就说明走的确实是插件（免跳转）路径而不是拉 App。
%hook WBPluginRecordingWebView
- (void)loadHTMLString:(NSString *)html baseURL:(NSURL *)url {
    WTLog(@"WEBVIEW loadHTMLString htmlLen=%lu", (unsigned long)html.length);
    %orig;
}
%end

// 1.3.3 精简：canUseWcVoiceByConfig（getter，0 命中）已删，只留 setter ——
// 它才是配置下发/同步真正发生的地方，1.3.2 实测两进程各命中一次。
%hook WBVoiceInputService
- (void)setCanUseWcVoiceByConfig:(BOOL)v {
    WTLog(@"SVC.setCanUseWcVoiceByConfig = %d", (int)v);
    WTBacktrace("setConfig", 8);
    %orig;
}
%end

// ⭐ 免跳转真正执行的载体：WBPluginWebViewRecorder。
// 反汇编符号表拿到了它的全部方法，其中这五个能完整回答「WebView 录音到底成没成」：
//   logStep:details:error:                         WeType 自己的分步日志（loadNotStarted/loadFailed…）
//   startWithSessionId:inputBeganTimeUs:startConfirmedTimeUs:   录音会话开始
//   startWebCaptureInView:                         真正启动 Web 采集
//   deliverPCM:volume:arrivalTime:                 收到 JS 回传的 PCM 帧 ← 只有它才算「录音成功」
//   failWithMessage: / failWithError:...           失败原因
%hook WBPluginWebViewRecorder
- (void)logStep:(id)step details:(id)details error:(id)err {
    // details 实测是堆对象（0x280xxxxxx / 0x107xxxxxx），可以安全按 %@ 打。
    // 但仍加一层指针范围保护：万一某个调用点传的是标量，objc_retain 会直接崩。
    uintptr_t dp = (uintptr_t)details;
    uintptr_t ep = (uintptr_t)err;
    BOOL dok = (dp > 0x100000000ULL && dp < 0x800000000000ULL);
    BOOL eok = (ep > 0x100000000ULL && ep < 0x800000000000ULL);
    WTLog(@"REC.step %@ | %@ | err=%@", step,
          dok ? (id)details : nil, eok ? (id)err : nil);
    %orig;
}
- (void)startWithSessionId:(id)sid inputBeganTimeUs:(unsigned long long)a startConfirmedTimeUs:(unsigned long long)b {
    // ⚠️ 后两个是 uint64 时间戳（微秒），不是对象！
    // 1.2.0 声明成 id 导致 objc_retain(0x0c250cee43) 崩溃，键盘扩展一按语音就死。
    WTLog(@"REC.start session=%@ began=%llu confirmed=%llu", sid, a, b);
    %orig;
}
- (void)startWebCaptureInView:(id)view {
    WTLog(@"REC.startWebCapture view=%@", view);
    %orig;
}
- (void)deliverPCM:(id)pcm volume:(float)vol arrivalTime:(unsigned long long)t {
    // PCM 帧高频到达（每秒数十帧），只记首帧和每 100 帧一次，避免日志爆炸。
    static int n = 0;
    n++;
    if (n <= 3 || n % 100 == 0) {
        WTLog(@"REC.pcm #%d bytes=%lu vol=%.3f", n, (unsigned long)[pcm length], vol);
    }
    %orig;
}
- (void)failWithMessage:(void *)msg {
    WTLog(@"REC.FAIL msg=%p", msg);
    WTBacktrace("rec-fail", 8);
    %orig;
}
- (void)failWithError:(void *)err microphoneDurationMs:(unsigned long long)ms audioContextUse:(int)use {
    WTLog(@"REC.FAIL err=%p durMs=%llu ctxUse=%d", err, ms, use);
    WTBacktrace("rec-fail2", 8);
    %orig;
}
%end

// 1.3.3 精简：WBVoiceInputWeChatMode 整段删除 —— 1.3.1/1.3.2 两轮日志里
// transitionToLaunching 命中 0 次，说明「跳转模式」对象根本没被用到（它走的是
// resolved launch 内部的 openApplication），留着只是噪音。

// ⭐ 抓「谁把主 App 拉到前台」。
// 1.3.1 日志实证（pid=14723，05:48:19/20/22 三次）：
//   OPENAPP LS com.tencent.wetype 的栈 = WBFunctionToolBar → WBToolBarAuxiliary
//     → WBVoiceInputService → WBRootViewManager(_launchVoiceInputRecorderWithResolvedContext:)
//   也就是**拉起动作就在 resolved launch 方法内部**，与键盘内 WebView 录音是并联的两条路：
//   录音照样成（audioTrackReady + 6 帧 PCM + audioDrain complete），同时另开一条去 openApp。
//   跟 RainbowKeyboard 无关（那两帧是 backtrace_symbols 的符号归属误标）。
// 所以 1.3.2 起不再只观测，直接对宿主 bundle 做硬拦：
//   - 默认拦（= 完全不调原函数，返回 YES 假装成功）
//   - 在 AppGroup 放一个 WeTypeSpoof.allowopen 文件即可恢复原行为，方便 A/B 对照
//   - 拦的时候打一次栈，确认是哪条支路在拉
static NSString *WTBundleRefString(id obj) {
    if (!obj) return nil;
    NSString *s = nil;
    if ([obj isKindOfClass:[NSString class]]) s = (NSString *)obj;
    else if ([obj isKindOfClass:[NSURL class]]) s = [(NSURL *)obj absoluteString];
    else s = [obj description];
    return [s isKindOfClass:[NSString class]] ? s : nil;
}

static BOOL WTIsWeTypeBundle(id obj) {
    NSString *s = WTBundleRefString(obj);
    return s && [s rangeOfString:@"com.tencent.wetype"].location != NSNotFound;
}

// 宿主微信。注意 com.tencent.xin 也是企业微信 com.tencent.qy.xin 前缀的一部分，
// 但这里只用于「拦 wxkb 自己发起的拉起」，扩展进程不涉及企业微信，无需再细分。
static BOOL WTIsWeChatBundle(id obj) {
    NSString *s = WTBundleRefString(obj);
    return s && [s rangeOfString:@"com.tencent.xin"].location != NSNotFound;
}

// 默认拦；allowopen 文件存在则放行（对照实验用）
static BOOL WTBlockOpenEnabled(void) {
    static int cached = -1;
    if (cached < 0) {
        cached = WTAllowOpenFile() ? 0 : 1;
        WTLog(@"BLOCKOPEN enabled=%d", cached);
    }
    return cached == 1;
}

// 1.3.3：拦截必须跟着「当前模式」走，否则切回快捷唤醒也拉不起 App。
// 只问一次 WBVoiceInputPolicy.shouldUsePluginRecording（纯计算，无副作用），
// 它内部会调 effectiveRecordingStandbyMode，而后者已被我们恢复成原生值。
static BOOL WTInPluginRecordingMode(void) {
    Class cls = NSClassFromString(@"WBVoiceInputPolicy");
    if (!cls) return NO;
    SEL sel = NSSelectorFromString(@"shouldUsePluginRecording");
    if (![cls respondsToSelector:sel]) return NO;
    return ((BOOL (*)(id, SEL))objc_msgSend)((id)cls, sel);
}

%hook LSApplicationWorkspace
- (BOOL)openApplicationWithBundleID:(id)bid {
    BOOL pluginMode = WTInPluginRecordingMode();
    // ⭐ 1.3.4：免跳转模式下每句话录音结束后 3~4 秒，wxkb 会自己 open 一次宿主微信
    // （把识别结果交回去）。人在微信里感知不到，一旦切到别的 App 就会被硬拽回前台。
    // 实测上屏走的是 textDocumentProxy，不依赖微信在前台 ⇒ 这里一并拦掉。
    if (WTIsWeChatBundle(bid) && WTBlockOpenEnabled() && pluginMode) {
        static int c = 0; c++;
        if (c <= 5) { WTLog(@"OPENAPP BLOCKED WeChat #%d %@", c, bid); WTBacktrace("blocked-wx", 6); }
        return YES;
    }
    if (WTIsWeTypeBundle(bid) && WTBlockOpenEnabled() && pluginMode) {
        static int n = 0; n++;
        if (n <= 5) { WTLog(@"OPENAPP BLOCKED LS #%d %@", n, bid); WTBacktrace("blocked", 6); }
        return YES;
    }
    if (WTIsWeTypeBundle(bid)) {
        // 免跳转关闭时这里的调用是正常的（快捷唤醒要真的拉起主 App），
        // 只在前几次打栈，避免刷屏。
        static int m = 0; m++;
        if (m <= 3) { WTLog(@"OPENAPP LS pass %@", bid); WTBacktrace("openapp", 10); }
    } else {
        WTLog(@"OPENAPP LS %@", bid);
    }
    return %orig;
}
- (BOOL)openApplicationWithBundleID:(id)bid options:(id)opts error:(id *)err {
    BOOL pluginMode = WTInPluginRecordingMode();
    if (WTIsWeChatBundle(bid) && WTBlockOpenEnabled() && pluginMode) {
        static int c = 0; c++;
        if (c <= 5) { WTLog(@"OPENAPP BLOCKED WeChat+opt #%d %@", c, bid); }
        return YES;
    }
    if (WTIsWeTypeBundle(bid) && WTBlockOpenEnabled() && pluginMode) {
        static int n = 0; n++;
        if (n <= 5) { WTLog(@"OPENAPP BLOCKED LS+opt #%d %@", n, bid); WTBacktrace("blocked2", 6); }
        return YES;
    }
    if (WTIsWeTypeBundle(bid)) WTLog(@"OPENAPP LS+opt pass %@", bid);
    return %orig;
}
%end

%ctor {
    @autoreleasepool {
        MSHookFunction((void *)sysctlbyname, (void *)wt_sysctlbyname, (void **)&wt_orig_sysctlbyname);
        MSHookFunction((void *)uname,       (void *)wt_uname,       (void **)&wt_orig_uname);
        MSHookFunction((void *)sysctl,      (void *)wt_sysctl,      (void **)&wt_orig_sysctl);
        %init;

        // 日志首行固定打版本：设备上跑的是哪一版，一眼可辨。
        WTLog(@"=== WeTypeSpoof v%s bof pid=%d ===", WTS_VERSION, getpid());

        // 同时打「对外值」与「真实值」：对外值是走我们自己 hook 的结果，
        // 真实值走原函数，两者对比就能证明伪装在这条进程里到底生没生效。
        char fake[64] = {0}, real[64] = {0};
        size_t n1 = sizeof(fake), n2 = sizeof(real);
        sysctlbyname("hw.machine", fake, &n1, NULL, 0);
        if (wt_orig_sysctlbyname) wt_orig_sysctlbyname("hw.machine", real, &n2, NULL, 0);
        WTLog(@"ctor ready, hw.machine fake=%s real=%s allowopen=%d", fake, real, (int)WTAllowOpenFile());
    }
}
