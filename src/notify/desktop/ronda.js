// Shows the text in `message` next to this app and writes to `result` how that went.
// Clicking a notification starts the app again: there is no message then, so it opens
// the file named in `report`.
ObjC.import('Foundation');
ObjC.import('UserNotifications');

const UTF8 = 4;
const ALERT = 4;

function act() {
  const base = $.NSBundle.mainBundle.bundlePath.stringByDeletingLastPathComponent.js;
  const app = Application.currentApplication();
  app.includeStandardAdditions = true;
  const quote = (text) => "'" + text.replace(/'/g, "'\\''") + "'";

  const path = base + '/message';
  if (!$.NSFileManager.defaultManager.fileExistsAtPath(path)) {
    app.doShellScript(
      'f=$(cat ' + quote(base + '/report') + '); open "$f" || open -t "$f"');
    return;
  }
  const text = $.NSString.stringWithContentsOfFileEncodingError(path, UTF8, null);
  $.NSFileManager.defaultManager.removeItemAtPathError(path, null);

  const center = $.UNUserNotificationCenter.currentNotificationCenter;
  // Asks the first time only.
  const permission = wait((done) =>
    center.requestAuthorizationWithOptionsCompletionHandler(
      ALERT, (allowed, error) => done(allowed ? 'ok' : 'denied')));
  let result = permission;
  if (permission === 'ok') {
    const content = $.UNMutableNotificationContent.alloc.init;
    content.title = 'Ronda';
    content.body = text;
    // The same name every time, so a new notification replaces the last one.
    const request = $.UNNotificationRequest.requestWithIdentifierContentTrigger(
      'ronda', content, $());
    let problem = null;
    result = wait((done) =>
      center.addNotificationRequestWithCompletionHandler(
        request, (error) => { problem = error; done('added'); }));
    if (result === 'added') {
      result = problem && !problem.isNil()
        ? 'failed ' + ObjC.unwrap(problem.localizedDescription) : 'ok';
    }
  }
  $(result).writeToFileAtomicallyEncodingError(base + '/result', true, UTF8, null);
}

// The answer comes on another thread, where anything but setting a variable crashes.
function wait(start) {
  let answer = null;
  start((value) => { answer = value; });
  for (let i = 0; i < 300 && answer === null; i++) delay(0.2);
  return answer || 'unanswered';
}

function run() { act(); }
function reopen() { act(); }
