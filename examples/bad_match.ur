mod bad_match

pub enum State {
    Ready,
    Running,
    Failed,
}

pub fn main()
    uses [IO]
{
    let s = State.Ready
    match s {
        State.Ready => print("ready"),
        State.Running => print("running"),
    }
}
