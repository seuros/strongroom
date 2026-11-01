use super::*;
use probabilistic_machines::mix64;

fn at(origin: Instant, seconds: u64) -> Instant {
    origin + Duration::from_secs(seconds)
}

#[test]
fn reports_the_last_complete_window_until_it_goes_stale() {
    let origin = Instant::now();
    let window = DistinctWindow::new(origin);
    for item in 0..3 {
        window.add(mix64(item), at(origin, 1));
    }
    window.add(mix64(0), at(origin, 2));
    assert_eq!(window.estimate(at(origin, 30)).round(), 0.0);
    assert_eq!(window.estimate(at(origin, 61)).round(), 3.0);
    assert_eq!(window.estimate(at(origin, 121)).round(), 0.0);
}

#[test]
fn a_gap_of_two_windows_forgets_both() {
    let origin = Instant::now();
    let window = DistinctWindow::new(origin);
    window.add(mix64(1), at(origin, 1));
    window.add(mix64(2), at(origin, 125));
    assert_eq!(window.estimate(at(origin, 125)).round(), 0.0);
    assert_eq!(window.estimate(at(origin, 185)).round(), 1.0);
}

#[test]
fn a_reading_taken_before_the_rotation_keeps_the_previous_window() {
    let origin = Instant::now();
    let window = DistinctWindow::new(origin);
    window.add(mix64(1), at(origin, 1));
    window.add(mix64(2), at(origin, 61));
    window.add(mix64(3), at(origin, 59));
    assert_eq!(window.estimate(at(origin, 61)).round(), 1.0);
    assert_eq!(window.estimate(at(origin, 121)).round(), 2.0);
}
