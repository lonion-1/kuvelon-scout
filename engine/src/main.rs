use std::collections::HashSet;
use std::io::{self,BufRead,Write};
fn main(){
 let stdin=io::stdin();let mut out=io::stdout().lock();let mut seen=HashSet::new();
 for line in stdin.lock().lines(){
  let line=match line{Ok(l)=>l,Err(_)=>std::process::exit(1)};
  let t=line.trim();if t.is_empty(){continue}
  if !t.starts_with('{')||!t.ends_with('}'){std::process::exit(2)}
  let key=t.to_lowercase();
  if seen.insert(key){writeln!(out,"{}",t).unwrap();}
 }
}
